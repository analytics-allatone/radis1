# RADIS 9.35.6 — Fix the import-validation path bug (compile now completes)

9.35.4/9.35.5 made the compile run and run fast; this fixes the last bug. The compile finished (all 483 → .so),
but the validation step crashed with `FileNotFoundError: /build/out/src/out/src` — build-compiled.sh had already
`cd`-ed into the output dir and then passed the **relative** path again, doubling it. Fixed by using the
absolute output path. Verified end to end with the exact `src out/src` invocation. 9.35.6 contains 9.35.5.

Rebuild:
```bash
bash tools/make-release.sh 9.35.6 https://github.com/<you>/radis/releases/download/v9.35.6
```
It should now finish: `compiled to .so: 483` → `validating ...` → `compiled & stripped: ~390, kept as source:
~90` → `Compiled server imports cleanly` → three dist/ files.
