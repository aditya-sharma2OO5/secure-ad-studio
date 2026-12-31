"""Private Garage S3 storage adapter with edge-proxied SigV4 signed URLs (ADR-0001/0002, S-5)."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from urllib.parse import urlparse

import boto3
from botocore.client import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.config import Settings

SIGNED_URL_EDGE_PREFIX = "/storage-signed"


@dataclass(frozen=True)
class StoredObjectInfo:
    key: str
    size_bytes: int
    sha256_hex: str


def deterministic_output_key(job_id: uuid.UUID) -> str:
    """Deterministic write-once storage key for job output (J-8)."""
    return f"outputs/{job_id}/simulated-ad.json"


def random_upload_key(extension: str) -> str:
    """Random key preventing filename injection or enumeration (S-5)."""
    return f"uploads/{uuid.uuid4().hex}.{extension}"


class GarageStorage:
    def __init__(self, settings: Settings) -> None:
        self._bucket = settings.GARAGE_BUCKET_NAME
        self._ttl_seconds = settings.SIGNED_URL_TTL_SECONDS
        s3_cfg = Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            connect_timeout=settings.HTTP_TIMEOUT_SECONDS,
            read_timeout=settings.HTTP_TIMEOUT_SECONDS,
            retries={"max_attempts": 2, "mode": "standard"},
        )
        # Privileged RWO client for internal put/head/health operations only.
        self._client = boto3.client(
            "s3",
            endpoint_url=settings.GARAGE_ENDPOINT_URL,
            region_name=settings.GARAGE_S3_REGION,
            aws_access_key_id=settings.GARAGE_S3_ACCESS_KEY_ID,
            aws_secret_access_key=settings.GARAGE_S3_SECRET_ACCESS_KEY,
            config=s3_cfg,
        )
        # Dedicated read-only client used solely to sign client download URLs (F-003).
        # Note: AWS SigV4 embeds this access key ID as a public identifier in X-Amz-Credential=.
        self._download_client = boto3.client(
            "s3",
            endpoint_url=settings.GARAGE_ENDPOINT_URL,
            region_name=settings.GARAGE_S3_REGION,
            aws_access_key_id=settings.GARAGE_DOWNLOAD_ACCESS_KEY_ID,
            aws_secret_access_key=settings.GARAGE_DOWNLOAD_SECRET_ACCESS_KEY,
            config=s3_cfg,
        )

    def put_bytes(self, key: str, data: bytes, content_type: str) -> StoredObjectInfo:
        digest = hashlib.sha256(data).hexdigest()
        self._client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentType=content_type,
            Metadata={"sha256": digest},
        )
        return StoredObjectInfo(key=key, size_bytes=len(data), sha256_hex=digest)

    def head_object(self, key: str) -> StoredObjectInfo | None:
        try:
            resp = self._client.head_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in {"404", "NoSuchKey", "NotFound"}:
                return None
            raise
        metadata = resp.get("Metadata")
        sha_hex = ""
        if isinstance(metadata, dict) and isinstance(metadata.get("sha256"), str):
            sha_hex = str(metadata["sha256"])
        return StoredObjectInfo(
            key=key,
            size_bytes=int(resp["ContentLength"]),
            sha256_hex=sha_hex,
        )

    def presign_edge_get_url(self, key: str) -> tuple[str, int]:
        """Generate internal SigV4 GET URL using read-only key and rewrite to /storage-signed/."""
        internal_url: str = self._download_client.generate_presigned_url(
            ClientMethod="get_object",
            Params={"Bucket": self._bucket, "Key": key},
            ExpiresIn=self._ttl_seconds,
            HttpMethod="GET",
        )
        parsed = urlparse(internal_url)
        if not parsed.query:
            raise RuntimeError("Generated presigned URL is missing SigV4 query parameters")
        edge_path = f"{SIGNED_URL_EDGE_PREFIX}{parsed.path}?{parsed.query}"
        return edge_path, self._ttl_seconds

    def check_health(self) -> bool:
        try:
            self._client.head_bucket(Bucket=self._bucket)
            return True
        except (BotoCoreError, ClientError):
            return False
