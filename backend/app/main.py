"""FastAPI application implementing WS1 API surface, auth, CSRF, RBAC, and JSON logs."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

import redis
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.responses import Response as FastAPIResponse
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.auth_deps import (
    AuthenticatedUser,
    get_current_user,
    get_settings,
    require_admin,
    require_admin_csrf,
    require_csrf,
    require_same_origin,
)
from app.config import Settings, load_settings
from app.db import create_db_engine, create_session_factory, set_rls_context, transaction_scope
from app.images import InvalidImageError, validate_and_reencode_image
from app.logging_utils import configure_logging, job_id_var, request_id_var
from app.metrics import (
    get_api_metrics,
    render_api_metrics_bytes,
    status_class_label,
)
from app.schemas import (
    AdminAuditItem,
    AdminCreditAdjustRequest,
    AdminJobItem,
    AdminUserItem,
    AuthCredentialsRequest,
    CreditLedgerItem,
    CreditsResponse,
    GenerateJobRequest,
    GenerateJobResponse,
    JobResponse,
    LoginRequest,
    OutputUrlResponse,
    ProductResponse,
    UserMeResponse,
)
from app.security import (
    SESSION_COOKIE_NAME,
    RateLimiterUnavailableError,
    check_rate_limit,
    generate_csrf_token,
    generate_opaque_token,
    hash_identifier,
    hash_password,
    hash_session_token,
    verify_dummy_password,
    verify_password,
    verify_turnstile,
)
from app.storage import GarageStorage, random_upload_key

REQUEST_ID_HEADER = "x-request-id"
IDEMPOTENCY_HEADER = "idempotency-key"


def create_app() -> FastAPI:
    settings = load_settings()
    configure_logging(settings.SERVICE_NAME, settings.LOG_LEVEL, settings.PROMPT_CANARY_TOKEN)
    logger = logging.getLogger(__name__)
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)
    rl_timeout = min(1.5, settings.HTTP_TIMEOUT_SECONDS)
    redis_client = redis.Redis(
        host=settings.REDIS_HOST,
        port=settings.REDIS_PORT,
        password=settings.REDIS_PASSWORD,
        db=1,
        socket_timeout=rl_timeout,
        socket_connect_timeout=rl_timeout,
        retry=Retry(NoBackoff(), 0),
        decode_responses=True,
    )
    api_metrics = get_api_metrics()
    storage = GarageStorage(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        logger.info("api started")
        try:
            yield
        finally:
            redis_client.close()
            engine.dispose()
            logger.info("api stopped gracefully")

    app = FastAPI(
        title="secure-ad-studio API",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.APP_ENV != "production" else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.redis = redis_client
    app.state.storage = storage

    @app.middleware("http")
    async def request_context_and_headers(request: Request, call_next):
        incoming_id = request.headers.get(REQUEST_ID_HEADER)
        if incoming_id is not None and 1 <= len(incoming_id) <= 128 and incoming_id.isascii():
            req_id = incoming_id
        else:
            req_id = uuid.uuid4().hex
        tok = request_id_var.set(req_id)
        request.state.is_synthetic = False
        t_start = time.monotonic()
        try:
            content_length = request.headers.get("content-length")
            max_body = settings.MAX_UPLOAD_BYTES + 262144
            if content_length is not None:
                try:
                    parsed_len = int(content_length)
                except ValueError:
                    return JSONResponse(
                        status_code=400, content={"detail": "Invalid Content-Length"}
                    )
                if parsed_len > max_body:
                    return JSONResponse(
                        status_code=413, content={"detail": "Request entity too large"}
                    )
            response: Response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            # Security headers (nosniff, DENY, Referrer-Policy, COOP, CORP, CSP, HSTS) are emitted
            # solely by edge nginx to avoid duplicate headers (F-005).
            response.headers["Cache-Control"] = "no-store"
            route_obj = request.scope.get("route")
            if route_obj is not None and hasattr(route_obj, "path"):
                route_path = str(route_obj.path)
            else:
                route_path = "unmatched"
            if route_path != "/metrics":
                elapsed = max(0.0, time.monotonic() - t_start)
                traffic_class = "synthetic" if request.state.is_synthetic else "user"
                api_metrics.http_requests_total.labels(
                    service=settings.SERVICE_NAME,
                    method=request.method,
                    path=route_path,
                    status=status_class_label(response.status_code),
                    traffic_class=traffic_class,
                ).inc()
                api_metrics.http_request_duration_seconds.labels(
                    service=settings.SERVICE_NAME,
                    method=request.method,
                    path=route_path,
                ).observe(elapsed)
            logger.info(
                "http request",
                extra={
                    "extra_fields": {
                        "method": request.method,
                        "path": request.url.path,
                        "status_code": response.status_code,
                    }
                },
            )
            return response
        finally:
            request_id_var.reset(tok)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, _exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": "Invalid request payload"})

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, exc: Exception):
        logger.error(
            "unhandled request exception",
            extra={"extra_fields": {"error_type": type(exc).__name__}},
        )
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    @app.get("/metrics")
    def metrics_endpoint() -> FastAPIResponse:
        body, content_type = render_api_metrics_bytes()
        return FastAPIResponse(content=body, media_type=content_type)

    @app.get("/api/health/live")
    def health_live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/health/ready")
    def health_ready(response: Response) -> dict[str, object]:
        db_ok = False
        redis_ok = False
        try:
            with transaction_scope(session_factory) as db:
                db.execute(text("SELECT 1"))
            db_ok = True
        except SQLAlchemyError:
            db_ok = False
        try:
            redis_ok = bool(redis_client.ping())
        except redis.RedisError:
            redis_ok = False
        storage_ok = storage.check_health()
        ready = db_ok and redis_ok and storage_ok
        if not ready:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {
            "status": "ready" if ready else "degraded",
            "db": db_ok,
            "redis": redis_ok,
            "storage": storage_ok,
        }

    def _client_ip(request: Request) -> str:
        forwarded = request.headers.get("x-real-ip")
        if forwarded is not None and forwarded.strip():
            return forwarded.strip()
        if request.client is not None:
            return request.client.host
        return "unknown"

    def _enforce_auth_rate_limit(request: Request, email: str, action: str) -> None:
        ip_key = hash_identifier(_client_ip(request), settings.CSRF_SECRET_KEY)
        email_key = hash_identifier(email, settings.CSRF_SECRET_KEY)
        try:
            ip_ok = check_rate_limit(
                redis_client,
                f"{action}:ip:{ip_key}",
                settings.LOGIN_RATE_LIMIT_PER_WINDOW,
                settings.LOGIN_RATE_WINDOW_SECONDS,
            )
            email_ok = check_rate_limit(
                redis_client,
                f"{action}:email:{email_key}",
                settings.LOGIN_RATE_LIMIT_PER_WINDOW,
                settings.LOGIN_RATE_WINDOW_SECONDS,
            )
        except RateLimiterUnavailableError as exc:
            logger.error("rate limiter unavailable", extra={"extra_fields": {"error": str(exc)}})
            api_metrics.rate_limit_unavailable_total.labels(action=action, mode="fail_closed").inc()
            raise HTTPException(status_code=503, detail="Service temporarily unavailable") from exc
        if not (ip_ok and email_ok):
            api_metrics.rate_limit_hits_total.labels(action=action).inc()
            raise HTTPException(
                status_code=429,
                detail="Too many requests",
                headers={"Retry-After": str(settings.LOGIN_RATE_WINDOW_SECONDS)},
            )

    def _enforce_user_rate_limit(
        user: AuthenticatedUser,
        action: str,
        limit: int,
        *,
        fail_open_for_outbox: bool = False,
        fail_open_mode: str | None = None,
    ) -> None:
        user_key = hash_identifier(str(user.user_id), settings.CSRF_SECRET_KEY)
        window = settings.API_RATE_WINDOW_SECONDS
        try:
            allowed = check_rate_limit(
                redis_client,
                f"user:{action}:{user_key}",
                limit,
                window,
            )
        except RateLimiterUnavailableError as exc:
            effective_mode = (
                fail_open_mode
                if fail_open_mode is not None
                else ("degraded_allow_outbox" if fail_open_for_outbox else None)
            )
            if effective_mode is not None:
                # Designed degraded state: e.g. J-4/INV-5 outbox enqueue or session revocation
                # on logout must still proceed when Redis is unreachable; edge limit_req stays on.
                api_metrics.rate_limit_unavailable_total.labels(
                    action=action, mode=effective_mode
                ).inc()
                logger.error(
                    "per-user rate limiter unavailable; edge limit_req remains active",
                    extra={
                        "extra_fields": {
                            "action": action,
                            "mode": effective_mode,
                            "error": str(exc),
                        }
                    },
                )
                return
            api_metrics.rate_limit_unavailable_total.labels(action=action, mode="fail_closed").inc()
            logger.error("rate limiter unavailable", extra={"extra_fields": {"error": str(exc)}})
            raise HTTPException(status_code=503, detail="Service temporarily unavailable") from exc
        if not allowed:
            api_metrics.rate_limit_hits_total.labels(action=action).inc()
            raise HTTPException(
                status_code=429,
                detail="Too many requests",
                headers={"Retry-After": str(window)},
            )

    @app.post("/api/auth/register", status_code=201)
    def register(
        payload: AuthCredentialsRequest,
        request: Request,
        _: Annotated[None, Depends(require_same_origin)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> dict[str, str]:
        normalized_email = payload.email.strip().lower()
        if "@" not in normalized_email or "." not in normalized_email.split("@")[-1]:
            raise HTTPException(status_code=400, detail="Invalid email format")
        _enforce_auth_rate_limit(request, normalized_email, "register")
        if not verify_turnstile(cfg, payload.turnstile_token, _client_ip(request)):
            api_metrics.auth_failures_total.labels(action="register", reason="bot_challenge").inc()
            raise HTTPException(status_code=403, detail="Bot challenge failed")
        pw_hash = hash_password(payload.password)
        new_user_id = uuid.uuid4()
        try:
            with transaction_scope(session_factory) as db:
                created = db.execute(
                    text("SELECT auth_register_user(:uid, :email, :pw_hash, :credits, true)"),
                    {
                        "uid": new_user_id,
                        "email": normalized_email,
                        "pw_hash": pw_hash,
                        "credits": cfg.REGISTER_INITIAL_CREDITS,
                    },
                ).scalar_one()
        except SQLAlchemyError as exc:
            logger.error(
                "register db error", extra={"extra_fields": {"error_type": type(exc).__name__}}
            )
            raise HTTPException(status_code=503, detail="Service temporarily unavailable") from exc
        # Generic message to prevent user enumeration (S-2).
        if not created:
            logger.info("register duplicate suppressed")
        else:
            api_metrics.auth_success_total.labels(action="register").inc()
        return {"message": "Account request processed. You may now sign in."}

    @app.post("/api/auth/login")
    def login(
        payload: LoginRequest,
        request: Request,
        response: Response,
        _: Annotated[None, Depends(require_same_origin)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> dict[str, object]:
        normalized_email = payload.email.strip().lower()
        _enforce_auth_rate_limit(request, normalized_email, "login")
        if not verify_turnstile(cfg, payload.turnstile_token, _client_ip(request)):
            api_metrics.auth_failures_total.labels(action="login", reason="bot_challenge").inc()
            raise HTTPException(status_code=403, detail="Bot challenge failed")

        with transaction_scope(session_factory) as db:
            row = (
                db.execute(
                    text(
                        "SELECT id, email, password_hash, role, is_active, is_fictional "
                        "FROM auth_get_user_by_email(:email)"
                    ),
                    {"email": normalized_email},
                )
                .mappings()
                .first()
            )

        if row is None or not bool(row["is_active"]):
            verify_dummy_password(payload.password)
            api_metrics.auth_failures_total.labels(
                action="login", reason="invalid_credentials"
            ).inc()
            raise HTTPException(status_code=401, detail="Invalid email or password")
        if not verify_password(payload.password, str(row["password_hash"])):
            api_metrics.auth_failures_total.labels(
                action="login", reason="invalid_credentials"
            ).inc()
            raise HTTPException(status_code=401, detail="Invalid email or password")
        api_metrics.auth_success_total.labels(action="login").inc()

        raw_token = generate_opaque_token()
        token_hash = hash_session_token(raw_token, cfg.SESSION_SECRET_KEY)
        session_id = uuid.uuid4()
        csrf_token = generate_csrf_token(session_id, cfg.CSRF_SECRET_KEY)
        with transaction_scope(session_factory) as db:
            db.execute(
                text(
                    "SELECT auth_create_session(:sid, :uid, :thash, :csrf, "
                    "now() + make_interval(secs => :ttl))"
                ),
                {
                    "sid": session_id,
                    "uid": row["id"],
                    "thash": token_hash,
                    "csrf": csrf_token,
                    "ttl": cfg.SESSION_TTL_SECONDS,
                },
            )
            set_rls_context(db, row["id"], str(row["role"]))
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (:id, :uid, :role, 'auth.login', 'session', :sid, :rid, '{}'::jsonb)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": row["id"],
                    "role": row["role"],
                    "sid": str(session_id),
                    "rid": request_id_var.get(),
                },
            )

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            max_age=cfg.SESSION_TTL_SECONDS,
            httponly=True,
            secure=cfg.SESSION_COOKIE_SECURE,
            samesite="lax",
            path="/",
        )
        return {
            "id": str(row["id"]),
            "email": row["email"],
            "role": row["role"],
            "csrf_token": csrf_token,
            "is_fictional": bool(row["is_fictional"]),
            "job_credit_cost": cfg.JOB_CREDIT_COST,
        }

    @app.post("/api/auth/logout")
    def logout(
        response: Response,
        user: Annotated[AuthenticatedUser, Depends(require_csrf)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> dict[str, str]:
        _enforce_user_rate_limit(
            user,
            "logout",
            cfg.USER_WRITE_RATE_LIMIT_PER_WINDOW,
            fail_open_mode="degraded_allow_logout",
        )
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            db.execute(
                text("UPDATE sessions SET revoked_at = now() WHERE id = :sid AND user_id = :uid"),
                {"sid": user.session_id, "uid": user.user_id},
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (:id, :uid, :role, 'auth.logout', 'session', :sid, :rid, '{}'::jsonb)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": user.user_id,
                    "role": user.role,
                    "sid": str(user.session_id),
                    "rid": request_id_var.get(),
                },
            )
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"status": "logged_out"}

    @app.get("/api/auth/me", response_model=UserMeResponse)
    def auth_me(
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> UserMeResponse:
        _enforce_user_rate_limit(user, "read", cfg.USER_READ_RATE_LIMIT_PER_WINDOW)
        return UserMeResponse(
            id=user.user_id,
            email=user.email,
            role=user.role,
            csrf_token=user.csrf_token,
            is_fictional=user.is_fictional,
            job_credit_cost=cfg.JOB_CREDIT_COST,
        )

    @app.post("/api/products", response_model=ProductResponse, status_code=201)
    async def upload_product(
        name: Annotated[str, Form()],
        file: Annotated[UploadFile, File()],
        user: Annotated[AuthenticatedUser, Depends(require_csrf)],
        cfg: Annotated[Settings, Depends(get_settings)],
    ) -> ProductResponse:
        _enforce_user_rate_limit(user, "write", cfg.USER_WRITE_RATE_LIMIT_PER_WINDOW)
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 120:
            raise HTTPException(status_code=400, detail="Invalid product name")
        raw = await file.read(cfg.MAX_UPLOAD_BYTES + 1)
        try:
            sanitized = validate_and_reencode_image(raw, cfg.MAX_UPLOAD_BYTES)
        except InvalidImageError as exc:
            raise HTTPException(status_code=415, detail=str(exc)) from exc

        key = random_upload_key(sanitized.extension)
        try:
            storage.put_bytes(key, sanitized.data, sanitized.content_type)
        except (BotoCoreError, ClientError) as exc:
            logger.error(
                "storage upload failed", extra={"extra_fields": {"error_type": type(exc).__name__}}
            )
            raise HTTPException(status_code=503, detail="Storage unavailable") from exc

        product_id = uuid.uuid4()
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            row = (
                db.execute(
                    text(
                        """
                    INSERT INTO products (
                        id, user_id, name, storage_key, content_type, size_bytes, sha256_hex
                    )
                    VALUES (:id, :uid, :name, :key, :mime, :size, :sha)
                    RETURNING id, name, content_type, size_bytes, created_at
                    """
                    ),
                    {
                        "id": product_id,
                        "uid": user.user_id,
                        "name": clean_name,
                        "key": key,
                        "mime": sanitized.content_type,
                        "size": len(sanitized.data),
                        "sha": sanitized.sha256_hex,
                    },
                )
                .mappings()
                .one()
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (
                        :id, :uid, :role, 'product.upload', 'product',
                        :pid, :rid, CAST(:details AS jsonb)
                    )
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": user.user_id,
                    "role": user.role,
                    "pid": str(product_id),
                    "rid": request_id_var.get(),
                    "details": json.dumps(
                        {"content_type": sanitized.content_type, "size_bytes": len(sanitized.data)}
                    ),
                },
            )
        return ProductResponse(**dict(row))

    @app.get("/api/products", response_model=list[ProductResponse])
    def list_products(
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[ProductResponse]:
        _enforce_user_rate_limit(user, "read", settings.USER_READ_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            rows = (
                db.execute(
                    text(
                        """
                    SELECT id, name, content_type, size_bytes, created_at
                    FROM products
                    WHERE user_id = :uid
                    ORDER BY created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"uid": user.user_id, "limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
        return [ProductResponse(**dict(r)) for r in rows]

    @app.post("/api/generate", response_model=GenerateJobResponse, status_code=202)
    def generate_job(
        payload: GenerateJobRequest,
        user: Annotated[AuthenticatedUser, Depends(require_csrf)],
        cfg: Annotated[Settings, Depends(get_settings)],
        idempotency_key: Annotated[str | None, Header(alias=IDEMPOTENCY_HEADER)] = None,
    ) -> GenerateJobResponse:
        _enforce_user_rate_limit(
            user,
            "write",
            cfg.USER_WRITE_RATE_LIMIT_PER_WINDOW,
            fail_open_for_outbox=True,
        )
        if idempotency_key is None or not (8 <= len(idempotency_key.strip()) <= 128):
            raise HTTPException(
                status_code=400,
                detail="Idempotency-Key header (8-128 chars) is required",
            )
        idem_key = idempotency_key.strip()
        if payload.failure_injection is not None and not cfg.ALLOW_FAILURE_INJECTION:
            raise HTTPException(status_code=403, detail="Failure injection is disabled")

        canonical_body = json.dumps(
            {
                "product_id": str(payload.product_id),
                "prompt": payload.prompt,
                "failure_injection": payload.failure_injection,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        request_hash = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
        req_id = request_id_var.get()
        effective_req_id = req_id if req_id is not None else uuid.uuid4().hex
        cost = cfg.JOB_CREDIT_COST

        try:
            with transaction_scope(session_factory) as db:
                set_rls_context(db, user.user_id, user.role)

                # Advisory lock serializes duplicate Idempotency-Key races for the same user+key.
                lock_hash = int.from_bytes(
                    hashlib.sha256(f"{user.user_id}:{idem_key}".encode()).digest()[:8],
                    byteorder="big",
                    signed=True,
                )
                db.execute(text("SELECT pg_advisory_xact_lock(:lk)"), {"lk": lock_hash})

                existing = (
                    db.execute(
                        text(
                            """
                        SELECT i.request_hash, j.id AS job_id, j.state,
                               j.credit_cost, j.is_simulated
                        FROM idempotency_keys i
                        JOIN jobs j ON j.id = i.job_id
                        WHERE i.user_id = :uid AND i.key = :key
                        """
                        ),
                        {"uid": user.user_id, "key": idem_key},
                    )
                    .mappings()
                    .first()
                )
                if existing is not None:
                    if str(existing["request_hash"]) != request_hash:
                        raise HTTPException(
                            status_code=409,
                            detail="Idempotency-Key reused with different request body",
                        )
                    api_metrics.idempotent_replays_total.inc()
                    return GenerateJobResponse(
                        job_id=existing["job_id"],
                        state=str(existing["state"]),
                        credit_cost=int(existing["credit_cost"]),
                        idempotent_replay=True,
                        is_simulated=bool(existing["is_simulated"]),
                    )

                product = db.execute(
                    text("SELECT id FROM products WHERE id = :pid AND user_id = :uid"),
                    {"pid": payload.product_id, "uid": user.user_id},
                ).first()
                if product is None:
                    raise HTTPException(status_code=404, detail="Product not found")

                # Atomic balance check + lock (INV-4: available_balance never goes negative).
                acct = db.execute(
                    text(
                        """
                        UPDATE credit_accounts
                        SET available_balance = available_balance - :cost,
                            reserved_balance = reserved_balance + :cost,
                            updated_at = now()
                        WHERE user_id = :uid
                          AND available_balance >= :cost
                        RETURNING available_balance
                        """
                    ),
                    {"uid": user.user_id, "cost": cost},
                ).first()
                if acct is None:
                    raise HTTPException(status_code=402, detail="Insufficient credits")

                job_id = uuid.uuid4()
                db.execute(
                    text(
                        """
                        INSERT INTO jobs (
                            id, user_id, product_id, user_prompt, state, credit_cost,
                            fencing_token, attempt, max_retries, is_simulated,
                            failure_injection, request_id
                        )
                        VALUES (
                            :id, :uid, :pid, :prompt, 'queued', :cost,
                            0, 0, :max_retries, true, :inj, :rid
                        )
                        """
                    ),
                    {
                        "id": job_id,
                        "uid": user.user_id,
                        "pid": payload.product_id,
                        "prompt": payload.prompt,
                        "cost": cost,
                        "max_retries": cfg.MAX_JOB_RETRIES,
                        "inj": payload.failure_injection,
                        "rid": effective_req_id,
                    },
                )
                db.execute(
                    text(
                        """
                        INSERT INTO credit_ledger (
                            id, user_id, job_id, entry_type, available_delta, reserved_delta,
                            reason, actor_user_id, metadata
                        )
                        VALUES (
                            :id, :uid, :jid, 'reserve', :avail_delta, :res_delta,
                            'job_submit_reservation', :uid, '{}'::jsonb
                        )
                        """
                    ),
                    {
                        "id": uuid.uuid4(),
                        "uid": user.user_id,
                        "jid": job_id,
                        "avail_delta": -cost,
                        "res_delta": cost,
                    },
                )
                db.execute(
                    text(
                        """
                        INSERT INTO idempotency_keys (user_id, key, request_hash, job_id)
                        VALUES (:uid, :key, :rhash, :jid)
                        """
                    ),
                    {"uid": user.user_id, "key": idem_key, "rhash": request_hash, "jid": job_id},
                )
                outbox_delay_s = 60 if user.is_synthetic else 0
                db.execute(
                    text(
                        """
                        INSERT INTO outbox (id, job_id, request_id, available_at)
                        VALUES (
                            :id, :jid, :rid, now() + make_interval(secs => :delay_s)
                        )
                        """
                    ),
                    {
                        "id": uuid.uuid4(),
                        "jid": job_id,
                        "rid": effective_req_id,
                        "delay_s": outbox_delay_s,
                    },
                )
                db.execute(
                    text(
                        """
                        INSERT INTO audit_log (
                            id, actor_user_id, actor_role, action,
                            target_type, target_id, request_id, details
                        )
                        VALUES (
                            :id, :uid, :role, 'job.generate', 'job',
                            :jid, :rid, CAST(:details AS jsonb)
                        )
                        """
                    ),
                    {
                        "id": uuid.uuid4(),
                        "uid": user.user_id,
                        "role": user.role,
                        "jid": str(job_id),
                        "rid": effective_req_id,
                        "details": json.dumps({"credit_cost": cost}),
                    },
                )
        except IntegrityError as exc:
            logger.warning(
                "generate integrity conflict",
                extra={"extra_fields": {"error_type": type(exc).__name__}},
            )
            raise HTTPException(status_code=409, detail="Request conflict") from exc

        j_tok = job_id_var.set(str(job_id))
        try:
            traffic_class = "synthetic" if user.is_synthetic else "user"
            api_metrics.jobs_created_total.labels(traffic_class=traffic_class).inc()
            logger.info(
                "job accepted and credits reserved", extra={"extra_fields": {"credit_cost": cost}}
            )
        finally:
            job_id_var.reset(j_tok)
        return GenerateJobResponse(
            job_id=job_id,
            state="queued",
            credit_cost=cost,
            idempotent_replay=False,
            is_simulated=True,
        )

    @app.get("/api/jobs", response_model=list[JobResponse])
    def list_jobs(
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[JobResponse]:
        _enforce_user_rate_limit(user, "read", settings.USER_READ_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            rows = (
                db.execute(
                    text(
                        """
                    SELECT id, product_id, state, credit_cost, attempt, max_retries,
                           is_simulated, error_code, (output_key IS NOT NULL) AS has_output,
                           request_id, created_at, started_at, completed_at
                    FROM jobs
                    WHERE user_id = :uid
                    ORDER BY created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"uid": user.user_id, "limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
        return [JobResponse(**dict(r)) for r in rows]

    @app.get("/api/jobs/{job_id}", response_model=JobResponse)
    def get_job(
        job_id: uuid.UUID,
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    ) -> JobResponse:
        _enforce_user_rate_limit(user, "read", settings.USER_READ_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            row = (
                db.execute(
                    text(
                        """
                    SELECT id, product_id, state, credit_cost, attempt, max_retries,
                           is_simulated, error_code, (output_key IS NOT NULL) AS has_output,
                           request_id, created_at, started_at, completed_at
                    FROM jobs
                    WHERE id = :jid AND user_id = :uid
                    """
                    ),
                    {"jid": job_id, "uid": user.user_id},
                )
                .mappings()
                .first()
            )
        if row is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return JobResponse(**dict(row))

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel_job(
        job_id: uuid.UUID,
        user: Annotated[AuthenticatedUser, Depends(require_csrf)],
    ) -> dict[str, str]:
        _enforce_user_rate_limit(user, "write", settings.USER_WRITE_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            row = db.execute(
                text(
                    """
                    UPDATE jobs
                    SET state = 'cancelled',
                        fencing_token = fencing_token + 1,
                        error_code = 'cancelled_by_user',
                        completed_at = now(),
                        updated_at = now()
                    WHERE id = :jid
                      AND user_id = :uid
                      AND state = 'queued'
                    RETURNING credit_cost
                    """
                ),
                {"jid": job_id, "uid": user.user_id},
            ).first()
            if row is None:
                exists = db.execute(
                    text("SELECT state FROM jobs WHERE id = :jid AND user_id = :uid"),
                    {"jid": job_id, "uid": user.user_id},
                ).first()
                if exists is None:
                    raise HTTPException(status_code=404, detail="Job not found")
                raise HTTPException(
                    status_code=409, detail="Job cannot be cancelled in current state"
                )
            cost = int(row[0])
            db.execute(
                text(
                    """
                    INSERT INTO credit_ledger (
                        id, user_id, job_id, entry_type, available_delta, reserved_delta,
                        reason, actor_user_id, metadata
                    )
                    VALUES (
                        :id, :uid, :jid, 'release', :avail, :res,
                        'cancelled_by_user', :uid, '{}'::jsonb
                    )
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": user.user_id,
                    "jid": job_id,
                    "avail": cost,
                    "res": -cost,
                },
            )
            db.execute(
                text(
                    """
                    UPDATE credit_accounts
                    SET available_balance = available_balance + :cost,
                        reserved_balance = reserved_balance - :cost,
                        updated_at = now()
                    WHERE user_id = :uid AND reserved_balance >= :cost
                    """
                ),
                {"uid": user.user_id, "cost": cost},
            )
            db.execute(
                text("SELECT api_cancel_outbox(:jid, :uid)"),
                {"jid": job_id, "uid": user.user_id},
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (:id, :uid, :role, 'job.cancel', 'job', :jid, :rid, '{}'::jsonb)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": user.user_id,
                    "role": user.role,
                    "jid": str(job_id),
                    "rid": request_id_var.get(),
                },
            )
        return {"job_id": str(job_id), "state": "cancelled"}

    @app.get("/api/jobs/{job_id}/output-url", response_model=OutputUrlResponse)
    def get_job_output_url(
        job_id: uuid.UUID,
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    ) -> OutputUrlResponse:
        _enforce_user_rate_limit(user, "read", settings.USER_READ_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            row = (
                db.execute(
                    text(
                        """
                    SELECT state, output_key, is_simulated
                    FROM jobs
                    WHERE id = :jid AND user_id = :uid
                    """
                    ),
                    {"jid": job_id, "uid": user.user_id},
                )
                .mappings()
                .first()
            )
        if row is None:
            raise HTTPException(status_code=404, detail="Job not found")
        if str(row["state"]) != "succeeded" or row["output_key"] is None:
            raise HTTPException(status_code=409, detail="Output not available")
        edge_url, ttl = storage.presign_edge_get_url(str(row["output_key"]))
        return OutputUrlResponse(
            job_id=job_id,
            download_url=edge_url,
            expires_in_seconds=ttl,
            is_simulated=bool(row["is_simulated"]),
        )

    @app.get("/api/credits", response_model=CreditsResponse)
    def get_credits(
        user: Annotated[AuthenticatedUser, Depends(get_current_user)],
        limit: Annotated[int, Query(ge=1, le=100)] = 25,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> CreditsResponse:
        _enforce_user_rate_limit(user, "read", settings.USER_READ_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, user.user_id, user.role)
            acct = (
                db.execute(
                    text(
                        "SELECT available_balance, reserved_balance "
                        "FROM credit_accounts WHERE user_id = :uid"
                    ),
                    {"uid": user.user_id},
                )
                .mappings()
                .one()
            )
            rows = (
                db.execute(
                    text(
                        """
                    SELECT id, job_id, entry_type, available_delta, reserved_delta,
                           reason, created_at
                    FROM credit_ledger
                    WHERE user_id = :uid
                    ORDER BY created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"uid": user.user_id, "limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
        return CreditsResponse(
            available_balance=int(acct["available_balance"]),
            reserved_balance=int(acct["reserved_balance"]),
            ledger=[CreditLedgerItem(**dict(r)) for r in rows],
            limit=limit,
            offset=offset,
        )

    @app.get("/api/admin/users", response_model=list[AdminUserItem])
    def admin_users(
        admin: Annotated[AuthenticatedUser, Depends(require_admin)],
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[AdminUserItem]:
        _enforce_user_rate_limit(admin, "admin", settings.ADMIN_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, admin.user_id, admin.role)
            rows = (
                db.execute(
                    text(
                        """
                    SELECT u.id, u.email, u.role, u.is_fictional, u.is_active,
                           a.available_balance, a.reserved_balance, u.created_at
                    FROM users u
                    JOIN credit_accounts a ON a.user_id = u.id
                    ORDER BY u.created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (:id, :uid, :role, 'admin.list_users', 'users', '*', :rid, '{}'::jsonb)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": admin.user_id,
                    "role": admin.role,
                    "rid": request_id_var.get(),
                },
            )
        api_metrics.admin_actions_total.labels(action="list_users").inc()
        return [AdminUserItem(**dict(r)) for r in rows]

    @app.get("/api/admin/jobs", response_model=list[AdminJobItem])
    def admin_jobs(
        admin: Annotated[AuthenticatedUser, Depends(require_admin)],
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[AdminJobItem]:
        _enforce_user_rate_limit(admin, "admin", settings.ADMIN_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, admin.user_id, admin.role)
            rows = (
                db.execute(
                    text(
                        """
                    SELECT id, user_id, product_id, state, credit_cost, attempt,
                           fencing_token, lease_expires_at, error_code, is_simulated,
                           created_at, completed_at
                    FROM jobs
                    ORDER BY created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (:id, :uid, :role, 'admin.list_jobs', 'jobs', '*', :rid, '{}'::jsonb)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": admin.user_id,
                    "role": admin.role,
                    "rid": request_id_var.get(),
                },
            )
        api_metrics.admin_actions_total.labels(action="list_jobs").inc()
        return [AdminJobItem(**dict(r)) for r in rows]

    @app.post("/api/admin/credits/adjust")
    def admin_adjust_credits(
        payload: AdminCreditAdjustRequest,
        admin: Annotated[AuthenticatedUser, Depends(require_admin_csrf)],
    ) -> dict[str, object]:
        _enforce_user_rate_limit(admin, "admin", settings.ADMIN_RATE_LIMIT_PER_WINDOW)
        if payload.delta == 0:
            raise HTTPException(status_code=400, detail="Adjustment delta must be non-zero")
        reason = payload.reason.strip()
        if len(reason) < 5:
            raise HTTPException(status_code=400, detail="Adjustment reason is required")
        with transaction_scope(session_factory) as db:
            set_rls_context(db, admin.user_id, admin.role)
            updated = (
                db.execute(
                    text(
                        """
                    UPDATE credit_accounts
                    SET available_balance = available_balance + :delta,
                        updated_at = now()
                    WHERE user_id = :target_uid
                      AND available_balance + :delta >= 0
                    RETURNING available_balance, reserved_balance
                    """
                    ),
                    {"target_uid": payload.user_id, "delta": payload.delta},
                )
                .mappings()
                .first()
            )
            if updated is None:
                exists = db.execute(
                    text("SELECT 1 FROM credit_accounts WHERE user_id = :uid"),
                    {"uid": payload.user_id},
                ).first()
                if exists is None:
                    raise HTTPException(status_code=404, detail="User account not found")
                raise HTTPException(
                    status_code=409, detail="Adjustment would make balance negative"
                )
            ledger_id = uuid.uuid4()
            db.execute(
                text(
                    """
                    INSERT INTO credit_ledger (
                        id, user_id, job_id, entry_type, available_delta, reserved_delta,
                        reason, actor_user_id, metadata
                    )
                    VALUES (
                        :id, :target_uid, NULL, 'adjustment', :delta, 0,
                        :reason, :actor, '{}'::jsonb
                    )
                    """
                ),
                {
                    "id": ledger_id,
                    "target_uid": payload.user_id,
                    "delta": payload.delta,
                    "reason": reason,
                    "actor": admin.user_id,
                },
            )
            db.execute(
                text(
                    """
                    INSERT INTO audit_log (
                        id, actor_user_id, actor_role, action,
                        target_type, target_id, request_id, details
                    )
                    VALUES (
                        :id, :uid, :role, 'admin.credits.adjust', 'user',
                        :target, :rid, CAST(:details AS jsonb)
                    )
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": admin.user_id,
                    "role": admin.role,
                    "target": str(payload.user_id),
                    "rid": request_id_var.get(),
                    "details": json.dumps(
                        {"delta": payload.delta, "reason": reason, "ledger_id": str(ledger_id)}
                    ),
                },
            )
        api_metrics.admin_actions_total.labels(action="credits_adjust").inc()
        return {
            "user_id": str(payload.user_id),
            "ledger_id": str(ledger_id),
            "available_balance": int(updated["available_balance"]),
            "reserved_balance": int(updated["reserved_balance"]),
        }

    @app.get("/api/admin/audit", response_model=list[AdminAuditItem])
    def admin_audit(
        admin: Annotated[AuthenticatedUser, Depends(require_admin)],
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> list[AdminAuditItem]:
        _enforce_user_rate_limit(admin, "admin", settings.ADMIN_RATE_LIMIT_PER_WINDOW)
        with transaction_scope(session_factory) as db:
            set_rls_context(db, admin.user_id, admin.role)
            rows = (
                db.execute(
                    text(
                        """
                    SELECT id, actor_user_id, actor_role, action, target_type, target_id,
                           request_id, details, created_at
                    FROM audit_log
                    ORDER BY created_at DESC
                    LIMIT :limit OFFSET :offset
                    """
                    ),
                    {"limit": limit, "offset": offset},
                )
                .mappings()
                .all()
            )
        return [AdminAuditItem(**dict(r)) for r in rows]

    return app


app = create_app()
