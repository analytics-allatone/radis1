# RADIS 9.35.7 — Fast "deploy now" build option (plain source image)

Lets you build the release in ~5 minutes instead of compiling, for when you need to deploy now and will add
code protection later. 9.35.7 contains 9.35.6.

## Two build modes, same commands

`make-release` now honours `RADIS_DOCKERFILE`:

- **Default (protected, slow):** compiles the logic to native `.so`.
  ```bash
  bash tools/make-release.sh 9.35.7 https://github.com/<you>/radis/releases/download/v9.35.7
  ```
- **Fast (deploy now, code readable):** plain source image, ~5 min, no compile.
  ```bash
  RADIS_DOCKERFILE=Dockerfile bash tools/make-release.sh 9.35.7 https://github.com/<you>/radis/releases/download/v9.35.7
  ```

Everything downstream is identical - upload the three `dist/` files to the GitHub release, install with the
one-liner. The fast image runs exactly the same; it just isn't obfuscated.

## Also builds the server directly (no GitHub) in fast mode
```bash
RADIS_DOCKERFILE=Dockerfile sudo -E bash install.sh <domain-or-ip>
```

Switch to the protected build any time by dropping `RADIS_DOCKERFILE` (compilation is fixed and working as of
9.35.6), or move to PyArmor later for full, fast obfuscation.
