"""Write a rendered gateway bundle into a temporary directory and run the real
`nginx -t` against it (paths rewritten from /etc/nginx/sentinel, /etc/nginx/sentinel-node
and /var/log/sentinel-waf). Used by the gateway render tests; skipped without nginx."""
import os
import shutil
import subprocess
import tempfile

GATEWAY_NGINX = os.path.join(os.path.dirname(__file__), "..", "..", "gateway", "nginx.conf")


def nginx_available() -> bool:
    return shutil.which("nginx") is not None and os.path.isdir("/usr/share/modsecurity-crs/rules")


NODE_HTTP_89 = ("map $remote_addr $sentinel_geo_country { default \"\"; }\n"      # what a v8.9 node writes
                "map $remote_addr $sentinel_geo_city { default \"\"; }\n"
                "map $remote_addr $sentinel_geo_asn { default \"\"; }\n"
                "map $remote_addr $sentinel_geo_asn_org { default \"\"; }\n")


def nginx_test(files: dict, node_http: str = NODE_HTTP_89,
               node_acme: str = "proxy_pass http://127.0.0.1:9;\n", node_files: dict | None = None) -> tuple[int, str]:
    """node_files: extra files under the node include dir, e.g. {"upstreams/s5_p1.conf": "server …;"}
    (v8.9: what the agent writes from upstreams.json + health probes)."""
    d = tempfile.mkdtemp(prefix="gwtest-")
    try:
        conf, node, logs = os.path.join(d, "sentinel"), os.path.join(d, "node"), os.path.join(d, "logs")
        for x in (conf, node, logs):
            os.makedirs(x)

        def fix(t: str) -> str:
            return (t.replace("/etc/nginx/sentinel-node", node).replace("/etc/nginx/sentinel", conf)
                    .replace("/var/log/sentinel-waf", logs))
        for rel, content in files.items():
            p = os.path.join(conf, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(fix(content))
        with open(os.path.join(node, "http.conf"), "w") as f:
            f.write(node_http)
        with open(os.path.join(node, "acme.conf"), "w") as f:
            f.write(node_acme)
        for rel, content in (node_files or {}).items():
            p = os.path.join(node, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(fix(content))
        main = fix(open(GATEWAY_NGINX).read()).replace("/run/nginx.pid", os.path.join(d, "nginx.pid"))
        main = main.replace("user www-data;", "")
        with open(os.path.join(d, "nginx.conf"), "w") as f:
            f.write(main)
        p = subprocess.run(["nginx", "-t", "-c", os.path.join(d, "nginx.conf"), "-e", os.path.join(logs, "e.log")],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, (p.stdout + p.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)
