# RADIS 9.35.4 — The actual fix: Cython couldn't run at all (missing distutils)

This is the root cause of every compiled-build failure you hit — and it was never disk, memory, or your code.
9.35.4 contains 9.35.3.

## What was really wrong

The build image is `python:3.12-slim`. **Python 3.12 removed `distutils`** (PEP 632). Cython still imports it,
and the slim image doesn't ship `setuptools` (which provides the `distutils` compatibility shim). So on your
machine **`cythonize` crashed immediately on every module**:
```
File ".../Cython/Build/Dependencies.py", line 740, in create_extension_list
    from distutils.extension import Extension
ModuleNotFoundError: No module named 'distutils'
```
Result: **zero modules compiled**. The older scripts hid this (kept all `.py`, exited 0) — which is exactly why
you could still read all the code and why the image was broken. The newer fail-loud check finally surfaced it.

## The fix (one line)

Install `setuptools` in the compile stage, which restores `distutils` for Python 3.12:
```dockerfile
RUN pip install --no-cache-dir setuptools "cython>=3.0" -r requirements.txt
```
`build-compiled.sh` also preflights for `distutils` now and stops with a clear message if it's ever missing
again.

Verified end to end on Python 3.12: modules compile to native `.so`, the validator reverts the FastAPI/Pydantic
modules that can't run compiled, and the server imports.

## Rebuild — this time it works

```bash
# build machine, unpacked 9.35.4:
bash tools/make-release.sh 9.35.4 https://github.com/<you>/radis/releases/download/v9.35.4
```
Expected output:
```
>> compiling 483 modules with Cython ...
>> compiled to .so: 483 module(s)
>> validating the compiled app imports ...
>> compiled & stripped: ~390   kept as readable source: ~90
Image: ~390 modules compiled to native .so, ~90 kept as source (routers / Pydantic models)
Compiled server imports cleanly.
```
Then the three `dist/` files appear. (You don't need the memory/disk/`CYTHON_JOBS` workarounds from the earlier
notes — those were chasing the wrong cause. Normal settings are fine.)

## Recap of what hides

- **Logic modules → native `.so`** (unreadable): detection, correlation, response, threat, collectors, analysis.
- **Kept as source** (can't run compiled): FastAPI route modules + Pydantic schemas; plus `alembic/` migrations
  and the `gateway/` WAF-node package. Your algorithms are compiled; the web/data plumbing is visible.

## Installing on the server

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.35.4.zip --yes
```
Or build the binary on your machine and install it with the one-liner — either way the compile now succeeds.
