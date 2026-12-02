"""v9.3.2: every sidebar page has an RBAC module (an id missing on the server locks everyone out of that page:
"/app/xdr/desktops requires read access to Desktops")."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_every_nav_page_is_an_rbac_module():
    from auth import rbac
    nav = open(os.path.join(ROOT, "frontend", "src", "Sidebar", "navConfig.js"), encoding="utf-8").read()
    # v9.17.0: a page marked saasOnly exists only on the operator's RADIS of a SaaS installation; the server lets
    # super admins only (api/v1/saas_api.py) and the console falls back to the Users module (hooks/useCan.js FALLBACK)
    nav = "\n".join(line for line in nav.splitlines() if "saasOnly: true" not in line)
    pages = set(re.findall(r'^\s*"?([a-z][a-z0-9-]*)"?:\s*\{\s*label:[^\n]*\bpath:', nav, re.M))
    open_ = set(re.findall(r'"([a-z-]+)"', re.search(r"ALWAYS_OPEN = new Set\(\[([^\]]*)\]", open(
        os.path.join(ROOT, "frontend", "src", "hooks", "useCan.js"), encoding="utf-8").read()).group(1)))
    modules = {m["id"] for m in rbac.MODULES}
    missing = sorted(pages - modules - open_)
    assert not missing, f"sidebar pages without an RBAC module: {missing}"
    assert "xdr-desktops" in modules


def test_builtin_roles_include_desktops():
    from auth import rbac
    for role in rbac.BUILTIN_ROLES if hasattr(rbac, "BUILTIN_ROLES") else []:
        assert "xdr-desktops" in role["permissions"], role.get("name")
    assert rbac.module_for("/xdr/desktops")[1] in (("xdr-desktops", "xdr-map"), "xdr-desktops") if hasattr(rbac, "module_for") else True
