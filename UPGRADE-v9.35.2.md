# RADIS 9.35.2 — Reliable compile (fixes "483 readable .py — core source leaked")

A build-reliability fix for the compiled image. On some build machines (notably Docker Desktop with a small
VM) the compile step produced **no** `.so` and left every `.py` in place, so `make-release`'s image check
correctly **refused** the release ("the image has 483 readable .py under /app/src"). The refusal was right —
it stopped an all-source image shipping — but the compile shouldn't have failed silently. 9.35.2 makes it
robust and loud. 9.35.2 contains 9.35.1.

## What caused it

Compiling 483 C modules in parallel with one gcc per CPU can exhaust a small build VM's memory; the compiles
get killed, no `.so` is produced, and every `.py` is kept. The old script then had no way to flag it — the
build "succeeded" with an all-source tree, and only the image check caught it.

## What changed in `tools/build-compiled.sh`

- **Parallelism is capped** at `min(nproc, 4)` (override with `CYTHON_JOBS`). This is the usual fix for the
  out-of-memory failure. For a very small build VM, set `CYTHON_JOBS=1`.
- **Preflight checks**: fails early with a clear message if `gcc`, the C toolchain, or the Python dev headers
  are missing.
- **Loud failure**: if **nothing** compiled, the script now **exits non-zero and prints the real compiler
  error**, instead of producing an all-source image. `Dockerfile.compiled` no longer swallows that failure.
- **Portable `.so` detection** (not the bash-only `compgen`), and it cleans the `build/` copies cythonize
  leaves behind (smaller image).

Net effect: the build either produces a properly compiled, source-free image, or it **stops at the compile
step with the actual reason** — no more silent all-source image.

## Rebuild

```bash
# on your build machine, in the unpacked 9.35.2 folder:
bash tools/make-release.sh 9.35.2 https://github.com/ashish-allatone/radis/releases/download/v9.35.2
```
If your build VM is small and it still struggles, force single-threaded compiling:
```bash
CYTHON_JOBS=1 bash tools/make-release.sh 9.35.2 https://github.com/ashish-allatone/radis/releases/download/v9.35.2
```
(The compile takes longer but won't run out of memory.) You should see
`Image core is source-free (/app/src has 0 readable .py)` and the three `dist/` files appear.

### To see the exact compile error quickly (optional)
Run the compile alone in a throwaway container:
```bash
docker run --rm -v "$PWD:/w" -w /w python:3.12-slim bash -lc \
  'apt-get update -qq && apt-get install -y -qq build-essential >/dev/null && pip install -q "cython>=3.0" && CYTHON_JOBS=2 bash tools/build-compiled.sh src /tmp/out 2>&1 | tail -30'
```
That prints what Cython/gcc actually report.
