# RADIS — fully compiled native binary (Nuitka)

Ships an image whose business logic is a **native binary** with **no readable Python source** inside the running
container, so the codebase can't be copied out of a running RADIS. This is opt-in; the default release stays the
fast source build.

## Why Nuitka (vs the earlier Cython attempt)

Cython could not compile RADIS's FastAPI route modules (`Depends`) or Pydantic models (`model_post_init`), so ~90
files had to stay readable. **Nuitka compiles those too** — verified: the exact `Depends` + `model_post_init`
patterns compile to native `.so` and run correctly. So a Nuitka build hides the whole application, not part of it.

## What's in the build

- `src/radis_main.py` — the entry point the binary runs (starts uvicorn with the app).
- `tools/build-nuitka.sh` — compiles the app (`--standalone`) into `radis_main.dist/` (binary + every app/dep
  module as native code). Package data (e.g. Sigma rule packs) is bundled with `--include-package-data`.
- `Dockerfile.nuitka` — build stage compiles; runtime stage ships the native binary plus the data that is meant
  to stay readable (agent binaries, install scripts, built UI), located via `RADIS_SRC_DIR` / `RADIS_APP_ROOT`
  (env), not `__file__` — so the binary finds its data even though its `__file__` moved.

## Cut a release with the compiled binary

```bash
# one command (build + GitHub release)
bash tools/release-github.sh 9.37.0 --nuitka

# or just build the artifacts
bash tools/make-release.sh 9.37.0 --nuitka
```

`make-release` then checks the image has **no readable `.py`** in the compiled bundle and that the native binary
**boots without import errors** before saving it. Install/update is unchanged (the installer loads the image and
runs it; HTTPS/Caddy, DB-preserve, app-only update all still apply).

## First build — validate on your Docker machine

A full Nuitka compile of this app is **slow and RAM-heavy** (give it plenty of RAM/disk and time). Build it once
directly to shake out any remaining dynamic-import/data-file issues before releasing:

```bash
# from the repo root, on a machine with Docker
docker build -f Dockerfile.nuitka -t radis-nuitka-test .
# then boot it and watch for import/data errors:
docker run --rm -e APP_ENV=development radis-nuitka-test   # Ctrl-C after it logs "Uvicorn running"
```

If it logs a `ModuleNotFoundError`, `ImportError`, or a missing-file error, send me the message — the fix is
almost always adding one `--include-package=<name>` / `--include-package-data=<name>` /
`--include-data-dir=<dir>` in `tools/build-nuitka.sh`, which we iterate until it boots clean. Once it boots, the
`--nuitka` release command above is all you run.

## Verify a built image has no source

```bash
docker run --rm radis-nuitka-test sh -c 'find /app/radis.dist -name "*.py" | wc -l'   # want 0 app .py
docker run --rm radis-nuitka-test sh -c 'ls -l /app/radis.dist/radis_main.bin'        # the native binary
```
