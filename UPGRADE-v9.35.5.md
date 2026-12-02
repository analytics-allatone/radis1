# RADIS 9.35.5 — Much faster compile (~4x)

A build-speed fix. 9.35.4 finally made the compile *run* (the `distutils`/`setuptools` fix); 9.35.5 makes it
fast. 9.35.5 contains 9.35.4.

## Why 9.35.4's build felt slow

It wasn't stuck — it was genuinely compiling 483 modules for the first time (every earlier build crashed in
seconds without compiling anything, which is why they seemed "fast"). Two things made it slower than it needed
to be:

- the compile was **capped at 4 parallel jobs** even on an 8-CPU machine, and
- gcc compiled the Cython-generated C with **full optimization (`-O2`)**, which is ~4x slower to build.

## What changed

- **Use all CPUs** by default (set `CYTHON_JOBS=N` only to *limit* it on a small/low-RAM VM).
- **`CFLAGS=-O0 -pipe`** for the compile — about **4x faster** to build, with negligible runtime difference for
  this web/glue code. Override by setting `CFLAGS` yourself if you want `-O2`.
- The compile step now prints that it's the long step and not stuck.

In a quick benchmark, 30 modules went from **141s → 35s**. On an 8-CPU machine the full build drops from
~40 minutes to roughly **10 minutes** (plus the import-validation pass).

## Your current 9.35.4 build

If it's still running, just let it finish — it will produce a correct image. 9.35.5 only makes the *next* build
faster. Rebuild with 9.35.5 to get the speed-up:
```bash
bash tools/make-release.sh 9.35.5 https://github.com/<you>/radis/releases/download/v9.35.5
```
Expected: `compiling 483 modules ... (8 parallel jobs; 8 cpus; CFLAGS=-O0 -pipe)` → finishes in minutes →
`compiled & stripped: ~390, kept as source: ~90` → `Compiled server imports cleanly`.
