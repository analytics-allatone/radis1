"""v9.35.3 - make a Cython-compiled RADIS tree that actually imports.

A FastAPI/Pydantic app cannot be fully Cython-compiled: route modules (Depends) and Pydantic models rely on
runtime introspection that Cython changes, so they compile but crash at import. This pass runs AFTER the
compile (while both .so and .py are present) and, whenever importing the app hits a compiled module that
fails, removes that module's .so so the readable .py takes over. It repeats until the whole app imports.

  python3 compile-validate.py <out-dir>

Prints the modules it had to keep as source. The caller then strips the .py of every module that still has a
working .so. Needs the app's dependencies importable (the compile stage installs requirements.txt).
"""
import glob, os, re, subprocess, sys

OUT = os.path.abspath(sys.argv[1])

# child: import main, then import every module in the tree; on the FIRST failure print the traceback.
CHILD = r'''
import importlib, os, sys, traceback
root = sys.argv[1]
def modname(path):
    rel = os.path.relpath(path, root)[:-3]
    if rel.endswith("/__init__"): rel = rel[:-9]
    return rel.replace("/", ".")
try:
    importlib.import_module("main")
    mods = []
    for dp, _, fs in os.walk(root):
        for f in fs:
            if f.endswith(".py") or (f.endswith(".so") and ".cpython" in f):
                p = os.path.join(dp, f)
                if f.endswith(".so"): p = p.split(".cpython")[0] + ".py"
                mods.append(modname(p))
    for m in sorted(set(mods)):
        if m in ("main",) or not m: continue
        try: importlib.import_module(m)
        except Exception:
            traceback.print_exc(); print("CULPRIT_IMPORT", m); sys.exit(1)
    sys.exit(0)
except Exception:
    traceback.print_exc(); sys.exit(1)
'''

def so_of(relpy):
    return glob.glob(os.path.join(OUT, relpy[:-3]) + ".*.so")

kept = []
env = {**os.environ, "APP_ENV": "development", "PYTHONPATH": OUT}
for attempt in range(600):
    p = subprocess.run([sys.executable, "-c", CHILD, OUT], cwd=OUT, env=env, capture_output=True, text=True)
    if p.returncode == 0:
        print(f">> validation OK - the app imports; {len(kept)} module(s) kept as source")
        break
    tb = p.stderr
    # deepest frame that is a compiled module in the tree -> the module to keep as source
    culprit = None
    for f in reversed(re.findall(r'File "([^"]+)", line \d+', tb)):
        rel = f[len(OUT) + 1:] if f.startswith(OUT) else f.lstrip("./")
        if rel.endswith(".py") and os.path.exists(os.path.join(OUT, rel)) and so_of(rel):
            culprit = rel; break
    if not culprit:
        m = re.search(r'CULPRIT_IMPORT (\S+)', tb)      # fall back to the module name the child reported
        if m:
            rel = m.group(1).replace(".", "/")
            for cand in (rel + ".py", rel + "/__init__.py"):
                if os.path.exists(os.path.join(OUT, cand)) and so_of(cand): culprit = cand; break
    if not culprit:
        sys.stderr.write(">> compile-validate STUCK (not a compiled-module failure):\n" + "\n".join(tb.splitlines()[-8:]) + "\n")
        sys.exit(2)
    for so in so_of(culprit): os.remove(so)       # the .py beside it takes over
    kept.append(culprit)
else:
    sys.stderr.write(">> compile-validate hit the attempt cap\n"); sys.exit(3)

if kept:
    print(">> kept as source because they do not survive compilation (FastAPI routers / Pydantic models):")
    for k in sorted(kept): print("     " + k)
# write the list for the caller / the image
with open(os.path.join(OUT, "kept-as-source.txt"), "a") as fh:
    for k in sorted(kept): fh.write(k + "\n")
