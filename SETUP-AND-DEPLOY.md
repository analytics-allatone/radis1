# RADIS CI/CD — setup & deploy steps

This bundle contains the automated release pipeline and the scripts it uses. Drop the files into your repo at the
same paths, then follow the steps below.

```
.github/workflows/release.yml      # the pipeline (build + publish a GitHub Release)
.github/workflows/deploy.yml        # (existing) deploy the development branch to your OCI server
tools/release-github.sh             # build + publish in one command (called by the workflow)
tools/make-release.sh               # builds the image + runtime bundle + install.sh
RELEASING.md                        # full reference
```

---

## A. Turn the pipeline on (one-time, in GitHub)

1. **Add the files & push.** Commit `.github/workflows/release.yml` (and the two `tools/` scripts if not already
   there) to your repo. The workflow only runs once it exists on the `main` / `development` branches.

2. **Give Actions permission to publish releases.**
   Repo → **Settings → Actions → General → Workflow permissions** → select **Read and write permissions** → Save.
   (The workflow uses the built-in `GITHUB_TOKEN`; this lets it create tags and releases. No personal token needed.)

3. **Make sure both branches exist:** `main` (production) and `development` (staging). Create `development` from
   `main` if you don't have it yet.

4. **Optional repo settings** — Settings → **Secrets and variables → Actions**:
   - Secret **`RADIS_LICENSE_PUBKEY`** — only if your build bakes in a license public key.
   - Variable **`NUITKA_JOBS`** — set to `2` *only if* a compiled (`main`) build ever runs out of memory on the
     runner. Leave unset otherwise.

That's it — the pipeline is live.

---

## B. How to release (what each push does)

| You push to… | It builds | Published as | Notes |
|---|---|---|---|
| **`development`** | **source** (readable, fast, no Nuitka) | pre-release **`vX.Y.Z-dev`** | rebuilt on every push (rolling) |
| **`main`** | **compiled** (Nuitka, source-protected) | release **`vX.Y.Z`** | only a `VERSION` bump cuts a new one |

- **Staging build:** `git push origin development` → watch **Actions → Release**. Pre-release `vX.Y.Z-dev` appears.
- **Production release:** bump the `VERSION` file to the new `X.Y.Z`, commit, `git push origin main` → release `vX.Y.Z`.
- **Manual run:** **Actions → Release → Run workflow** — choose *Build kind* (`auto` follows the branch, or force
  `nuitka` / `source`), optionally override the version, or tick *fast* (skip the headless Chromium).
- Before a `main` release, rebuild & commit the agent binaries under `src/binaries/` if the agent changed
  (`agent/build-linux.sh`; Windows exe per `WINDOWS.md`). They ship inside the release.

---

## C. Deploy / install on a server (from a published release)

Each release carries three assets: `radis-api-<ver>.tar.gz`, `radis-runtime-<ver>.tar.gz`, and `install.sh`.
The installer downloads the first two and brings everything up. Replace `<owner>/<repo>` and the version.

**Fresh install** (run inside `tmux` so an SSH drop can't kill it):
```bash
tmux
# production (compiled) release:
curl -fsSL https://github.com/<owner>/<repo>/releases/download/vX.Y.Z/install.sh | sudo bash -s -- <domain-or-ip>

# staging (source) pre-release — same command, -dev tag:
curl -fsSL https://github.com/<owner>/<repo>/releases/download/vX.Y.Z-dev/install.sh | sudo bash -s -- <domain-or-ip>
```
- Give a **domain** → HTTPS (Caddy on 443, auto Let's Encrypt) is set up automatically.
- Give a bare **IP** → stays on HTTP `:8000`.
- Optional: `--agent-store /u01/agent` to keep uploaded agent builds on a dedicated folder.

**Update a server already running RADIS** (keeps PostgreSQL + MQTT and all data; swaps only the app):
```bash
curl -fsSL https://github.com/<owner>/<repo>/releases/download/vX.Y.Z/install.sh | sudo bash -s -- <same-address>
```

**Open the firewall** (cloud security list / OS firewall): **80 + 443** (with a domain), **8000** (console on IP),
and **1883 + 8883** (agents). The installer opens the OS firewall; open the cloud firewall yourself.

**First run:** `docker ps` should show `radis`, `sentinelpg`, `sentinelmqtt` (and `radis-caddy` with a domain).
Open the console (`https://<domain>` or `http://<ip>:8000`) at **`/app/register`** and create the first super admin.

---

## D. (Optional) auto-deploy the development branch to your own server

`deploy.yml` already deploys `development` to an OCI host over SSH. To use it, add these repo **secrets**:
`OCI_HOST`, `OCI_USER`, `OCI_SSH_KEY`, and run `src/infra/I_setup.sh` once on that host to create its `.env`.
This is separate from the release pipeline above — releases publish artifacts; this runs the app on your box.
