# RADIS 9.35.1 — Build no longer fails if chromium can't install

A build-robustness fix. On some servers the image build failed at the optional **chromium** step
(`apt-get … chromium`, exit 100) — a flaky Debian mirror or a tight disk — and that aborted the whole update.
9.35.1 makes that step non-fatal and optional. 9.35.1 contains 9.35.0.

## What changed

- **Chromium install is now non-fatal.** chromium is only used for VAPT browser-based checks. If apt can't
  install it, the build prints a warning and continues instead of failing:
  `WARNING: chromium could not be installed - VAPT browser checks disabled.`
- **You can skip it entirely.** Set `VAPT_BROWSER=0` in `.env` for a faster build with no chromium:
  ```
  echo 'VAPT_BROWSER=0' >> .env
  ```
  The compose build passes it through (`VAPT_BROWSER: ${VAPT_BROWSER:-1}`).

Both `Dockerfile` and `Dockerfile.compiled` are updated.

## If your update just failed on chromium

Your previous version was rolled back automatically (RADIS is still up). To get the update in:

**Option A — don't build on the server at all (recommended).** Build the image once on your build machine
(where it works), publish it, and the server only *loads* the binary — no apt, no chromium build on the server:
```
# build machine:
bash tools/make-release.sh 9.35.1 https://github.com/ashish-allatone/radis/releases/download/v9.35.1
# upload the 3 dist/ files to the GitHub Release, then on the server:
curl -fsSL https://github.com/ashish-allatone/radis/releases/download/v9.35.1/install.sh | sudo bash -s -- radis.allatone.tech --https
```

**Option B — build on the server, skipping chromium:**
```
cd ~/sentinel-agent-main
echo 'VAPT_BROWSER=0' >> .env
bash update.sh ~/radis-v9.35.1.zip --yes
```

**Also check disk** — the update makes a database backup (yours was 3.4 GB) and the build needs several GB.
If `df -h /` is low, clear old backups in `../guardlynx-backups/` and run `docker system prune -f` first.

## Installing

```
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.35.1.zip --yes
```
