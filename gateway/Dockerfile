# GuardLynx WAF gateway: nginx + ModSecurity v3 + OWASP CRS, managed by GuardLynx.
# Same Ubuntu 24.04 packages the gateway was validated against (v9.5: + libnginx-mod-stream for the LB pair role):
#   nginx 1.24, libmodsecurity 3.0.12, ModSecurity-nginx 1.0.3, OWASP CRS 3.3.5, ngx_http_geoip2 3.4
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nginx libnginx-mod-http-modsecurity modsecurity-crs libnginx-mod-http-geoip2 libnginx-mod-stream \
      python3 ca-certificates curl tini \
 && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default
COPY nginx.conf /etc/nginx/nginx.conf
COPY agent.py mmdb.py glx_captcha.py glx_captcha_server.py /opt/sentinel/
# /etc/nginx/geoip           GeoIP database (bind mount, read-only; any Country or City .mmdb)
# /etc/nginx/sentinel-node   this node's own includes (GeoIP, trusted proxies, ACME forwarding)
# /var/lib/sentinel-waf      last good configuration + buffered logs/traffic (volume, survives updates)
# /var/cache/sentinel-waf    static-asset cache (v8.9, nginx proxy_cache; bounded, rebuilt on demand)
RUN mkdir -p /etc/nginx/sentinel/sites /etc/nginx/sentinel/modsec /etc/nginx/sentinel/certs /etc/nginx/sentinel/stream \
             /etc/nginx/geoip /etc/nginx/sentinel-node /var/lib/sentinel-waf /var/log/sentinel-waf /var/cache/sentinel-waf \
 && touch /etc/nginx/sentinel/http.conf \
 && chown www-data /var/log/sentinel-waf /var/cache/sentinel-waf \
 && nginx -t \
 && python3 /opt/sentinel/agent.py --version > /opt/sentinel/VERSION
LABEL org.opencontainers.image.title="GuardLynx WAF gateway"
EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8081/__sentinel/health || exit 1
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "/opt/sentinel/agent.py"]
