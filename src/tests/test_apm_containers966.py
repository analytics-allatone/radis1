"""v9.6.6 - APM Setup for a web server that runs in a container or a Kubernetes pod: the guide gives the
PERMANENT way (mounted file / ConfigMap / image), never an edit inside the running container, and the
one-click "Configure now" is not offered for it.

    cd src && python -m pytest tests/test_apm_containers966.py -q
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from apm import setup as S  # noqa: E402

CFG = {"os": "linux", "distro": "ol", "distro_like": "rhel fedora", "os_name": "Oracle Linux 9", "server": "nginx", "conf_path": "/etc/nginx/nginx.conf",
       "file": "/etc/nginx/nginx.conf", "context": "http", "directive": "access_log /var/log/nginx/access.log main;", "format_file": "/etc/nginx/nginx.conf"}


def _src(container, name, engine="nginx", cfg=None):
    return {"agent_name": "app-01", "name": name, "engine": engine, "site": None, "status": "no_timing", "hint": "no request time",
            "detail": {"format": "main", "lines": 10, "parsed": 10, "config": {**(cfg or CFG), "container": container}}}


def _text(g):
    return "\n".join(f"{s['title']}\n{s['text']}\n{s.get('code') or ''}" for s in g["steps"])


def test_docker_container_gets_the_mounted_file_steps():
    c = S.web_component(_src({"id": "bdfce282e8c4", "name": "shop-web", "runtime": "docker", "label": "shop-web", "image": "nginx:1.27", "kubernetes": False,
                              "log_path": "/var/log/nginx/access.log", "via": "stdout"}, "container shop-web: /var/log/nginx/access.log"))
    g, t = c["guide"], _text(c["guide"])
    titles = [s["title"] for s in g["steps"]]
    assert titles[0] == "A · Copy the configuration out of the container" and titles[-2:] == ["B · Give the changed file back as a mounted file", "C · Test the file, then recreate the container"]
    assert "sudo docker cp shop-web:/etc/nginx/nginx.conf ./nginx.conf" in t
    assert "- ./nginx.conf:/etc/nginx/nginx.conf:ro" in t and 'sudo docker run --rm -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" nginx:1.27 nginx -t' in t
    # the edit itself is the usual one, on the copy; the path in the access_log line is the container's, not the log's display name
    assert "Open your copy of nginx.conf (it is /etc/nginx/nginx.conf in the container)" in t and "log_format guardlynx" in t
    assert "access_log /var/log/nginx/access.log guardlynx;" in t and "container shop-web:" not in "".join(s.get("code") or "" for s in g["steps"])
    # nothing tells the user to reload a host service or to edit inside the container
    assert "systemctl reload" not in t and "Do not edit the file inside the running container (docker exec" in g["purpose"]
    assert "reads it from the runtime's log file on this host" in g["confirm"]
    assert c["configure"]["supported"] is False and c["configure"]["container"] is True and "would be lost when the container is recreated" in c["configure"]["what"]
    assert c["container"] == {"label": "shop-web", "name": "shop-web", "runtime": "docker", "image": "nginx:1.27", "kubernetes": False, "namespace": None,
                              "pod": None, "via": "stdout", "log_path": "/var/log/nginx/access.log"}


def test_kubernetes_pod_gets_the_configmap_steps():
    c = S.web_component(_src({"id": "abababababab", "name": "nginx", "runtime": "containerd", "label": "shop/web-7d9f-abcde (nginx)", "kubernetes": True, "namespace": "shop",
                              "pod": "web-7d9f-abcde", "pod_container": "nginx", "log_path": "/var/log/nginx/access.log", "via": "stdout"},
                             "container shop/web-7d9f-abcde (nginx): /var/log/nginx/access.log"))
    t = _text(c["guide"])
    assert "kubectl -n shop exec web-7d9f-abcde -c nginx -- cat /etc/nginx/nginx.conf > nginx.conf" in t
    assert "kubectl -n shop create configmap nginx-guardlynx-conf --from-file=nginx.conf --dry-run=client -o yaml | kubectl apply -f -" in t
    assert "mountPath: /etc/nginx/nginx.conf" in t and "subPath: nginx.conf" in t and "kubectl -n shop rollout restart deployment <name>" in t
    assert "docker" not in t and "kubectl exec … vi /etc/nginx/nginx.conf" in c["guide"]["purpose"] and c["container"]["kubernetes"] is True


def test_podman_and_apache_and_a_file_log():
    cfg = {"os": "linux", "distro": "ubuntu", "server": "apache", "conf_path": "/usr/local/apache2/conf/httpd.conf", "file": "/usr/local/apache2/conf/httpd.conf",
           "directive": "CustomLog /data/logs/access_log common"}
    c = S.web_component(_src({"id": "cdcdcdcdcdcd", "name": "legacy", "runtime": "podman", "label": "legacy", "kubernetes": False,
                              "log_path": "/data/logs/access_log", "via": "file"}, "container legacy: /data/logs/access_log", engine="apache", cfg=cfg))
    t = _text(c["guide"])
    assert "sudo podman cp legacy:/usr/local/apache2/conf/httpd.conf ./httpd.conf" in t and "<image> httpd -t" in t
    assert "CustomLog /data/logs/access_log guardlynx" in t and "apache2ctl" not in t.split("C · Test the file")[1]
    assert "The access log is a file inside the container" in c["guide"]["confirm"]


def test_a_host_server_is_unchanged():
    c = S.web_component({"agent_name": "app-01", "name": "/var/log/nginx/access.log", "engine": "nginx", "site": None, "status": "no_timing",
                         "detail": {"format": "main", "config": CFG}})
    assert c["container"] is None and c["configure"]["supported"] is True
    assert c["guide"]["steps"][-1]["title"] == "4 · Validate and reload" and "sudo nginx -t && sudo systemctl reload nginx" in c["guide"]["steps"][-1]["code"]
    assert "container" not in c["guide"]
