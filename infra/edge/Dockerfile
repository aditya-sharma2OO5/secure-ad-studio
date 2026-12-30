# syntax=docker/dockerfile:1
# Non-root read-only edge reverse proxy (D-3, ADR-0002 phase-1 baseline before P2 OWASP CRS).
FROM nginx:1.30-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce

RUN rm -f /etc/nginx/conf.d/default.conf && \
    mkdir -p /tmp/nginx/client_temp /tmp/nginx/proxy_temp /tmp/nginx/fastcgi_temp \
             /tmp/nginx/uwsgi_temp /tmp/nginx/scgi_temp && \
    chown -R 101:101 /tmp/nginx /var/cache/nginx

COPY nginx.conf /etc/nginx/nginx.conf

USER 101:101
EXPOSE 8443
CMD ["nginx", "-g", "daemon off;"]
