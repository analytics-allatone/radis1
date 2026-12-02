"""nginx.conf for the lab. ns: standard ports inside a private network namespace; root: high ports."""
import sys, os
mode, lab = sys.argv[1], os.path.abspath(sys.argv[2])
if mode == "ns":
    weak_https, weak_http, good_https, good_http = "127.0.0.2:443", "127.0.0.2:80", "127.0.0.1:443", "127.0.0.1:80"
    weak_up, good_up = 18201, 18202
else:
    weak_https, weak_http, good_https, good_http = "127.0.0.2:18441", None, "127.0.0.1:18442", None
    weak_up, good_up = 18211, 18212
good_headers = """
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;"""
conf = f"""
user root;
worker_processes 1;
pid {lab}/nginx-{mode}.pid;
error_log {lab}/nginx-{mode}-error.log;
events {{ worker_connections 256; }}
http {{
    access_log {lab}/nginx-{mode}-access.log;
    client_body_temp_path {lab}/tmp-{mode};
    proxy_temp_path {lab}/tmp-{mode};
    fastcgi_temp_path {lab}/tmp-{mode};
    uwsgi_temp_path {lab}/tmp-{mode};
    scgi_temp_path {lab}/tmp-{mode};
    server {{
        listen {weak_https} ssl;
        {"listen " + weak_http + ";" if weak_http else ""}
        server_name _;
        server_tokens on;
        ssl_certificate {lab}/weak.pem;
        ssl_certificate_key {lab}/weak.key;
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers "ALL:@SECLEVEL=0";
        location / {{ proxy_pass http://127.0.0.1:{weak_up}; proxy_pass_header Server; proxy_set_header Host $host; }}
    }}
    server {{
        listen {good_https} ssl;
        server_name localhost;
        server_tokens off;
        ssl_certificate {lab}/good.pem;
        ssl_certificate_key {lab}/good.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;
        {good_headers}
        location / {{ proxy_pass http://127.0.0.1:{good_up}; proxy_hide_header X-Powered-By; proxy_set_header Host $host; }}
    }}
    {"server { listen " + good_http + "; server_name localhost; server_tokens off; return 301 https://$host$request_uri; }" if good_http else ""}
}}
"""
os.makedirs(f"{lab}/tmp-{mode}", exist_ok=True)
open(f"{lab}/nginx-{mode}.conf", "w").write(conf)
print(f"{lab}/nginx-{mode}.conf")
