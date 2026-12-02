# RADIS 9.35.3 — Compiled image that actually boots (validated partial compilation)

This fixes the real reason the compiled image crashed on start (`cannot import name 'rules'`, the Pydantic
`model_post_init` error, etc.) and makes the build reliable. 9.35.3 contains 9.35.2.

## The honest reality

A FastAPI/Pydantic application **cannot be fully Cython-compiled**. FastAPI route modules (which use
`Depends(...)`) and Pydantic models rely on reading the Python source at runtime to build the request/response
machinery. When Cython turns those into native code, that introspection breaks — the modules compile, but the
server **crashes at startup**. That is what you were hitting: the earlier builds stripped the source of modules
that can't run compiled, so the server couldn't import them.

## What the build does now

`tools/build-compiled.sh` was rewritten to produce an image that is guaranteed to boot:

1. **Compile** every server module to native `.so` (keeping the `.py` for now).
2. **Validate** — import the whole app; for any compiled module that fails to import, **drop its `.so`** so the
   readable `.py` takes over. Repeat until the app imports cleanly.
3. **Strip** the `.py` of every module that kept a working `.so`.

So the result always imports, and it hides as much as is technically possible:

- **The logic modules → native `.so`** (no readable source): the detection, correlation, response, threat,
  collector, scanning and analysis code — your actual IP.
- **Kept as readable source** (unavoidable): the FastAPI **route modules** (`api/v1/*.py`) and the **Pydantic
  models/schemas**. These are the web/data-shape "plumbing," not your algorithms. DB migrations (`alembic/`)
  and the WAF-node package (`gateway/`) stay source too, as before.

`make-release` now **reports** the split (`N modules compiled to .so, M kept as source`) and **refuses to ship
an image that does not import** — so a broken compile can never reach a server again.

## Why the earlier builds broke

The old script compiled everything and stripped all `.py`, including modules that can't run compiled — the
server then couldn't import `epp.rules`, `core.settings`, etc. 9.35.3's validate-and-revert step is the fix.

## Rebuild

```bash
# build machine, in the unpacked 9.35.3 folder:
bash tools/make-release.sh 9.35.3 https://github.com/ashish-allatone/radis/releases/download/v9.35.3
```
You will see, e.g., `Image: 390 modules compiled to native .so, 90 kept as source` and
`Compiled server imports cleanly`, then the three `dist/` files. On a small build VM, `CYTHON_JOBS=1` and 6–8 GB
of Docker memory avoid out-of-memory failures.

The build takes longer now — it installs the app's dependencies in the compile stage and imports the whole app
to validate it — but the image it produces is one that actually starts.

## If you build on the server (update.sh)

Same pipeline runs; the container will start this time. Your previous version is kept until the new one is
healthy, so a failed build never takes you down.
