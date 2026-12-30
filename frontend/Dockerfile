# syntax=docker/dockerfile:1
# Multi-stage static SPA build -> non-root read-only nginx (D-3, D-7, ADR-0007).
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder

WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json vite.config.ts index.html ./
COPY src/ ./src/
RUN npm run typecheck && npm run build

FROM nginx:1.30-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS runtime

RUN rm -f /etc/nginx/conf.d/default.conf && \
    mkdir -p /tmp/nginx/client_temp /tmp/nginx/proxy_temp /tmp/nginx/fastcgi_temp \
             /tmp/nginx/uwsgi_temp /tmp/nginx/scgi_temp && \
    chown -R 101:101 /tmp/nginx /var/cache/nginx

COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=builder /build/dist /usr/share/nginx/html

USER 101:101
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
