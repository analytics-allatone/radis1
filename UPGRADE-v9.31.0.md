# RADIS 9.31.0 — One-command install, and the server shipped as a compiled image

A **packaging / deployment** release. No server, console or agent behaviour changed; no database change. 9.31.0
contains 9.30.0.

Two things:

1. **One command installs everything** on a fresh machine — Docker, PostgreSQL, MQTT and RADIS — with zero manual
   setup.
2. **The server can be shipped as a pre-built, compiled image** that carries no readable Python source, so
   `docker exec … cat` on the running container does not reveal the code.

## A. One-command install on a fresh server

From the unpacked package (builds on the box):

```bash
sudo bash install.sh radis.example.com      # domain (best for a dynamic IP)
sudo bash install.sh 137.23.38.11            # fixed IP
sudo bash install.sh                          # auto-detect the public IP
```

It installs Docker if missing, writes `.env` with fresh secrets, starts the whole stack (PostgreSQL + MQTT +
RADIS are all containers in `docker-compose.yml`), and opens the firewall (8000 / 1883 / 8883). PostgreSQL and
MQTT need no separate setup — they are part of the compose.

## B. Ship a compiled image (no readable source) + one-liner download install

This is the "give me a command that downloads it and sets everything up, zero manual" path.

**Once per release, on a build machine that has Docker:**

```bash
tools/make-release.sh 9.31.0 https://downloads.yourco.com/radis
```

It builds the **compiled** image (`Dockerfile.compiled`), saves it, assembles a runtime bundle (compose +
configs + agent binaries + ops scripts — **no source**), and writes a client `install.sh` with your URL baked
in. Upload the three files it prints to that URL.

**On ANY client machine, one command — nothing else:**

```bash
curl -fsSL https://downloads.yourco.com/radis/install.sh | sudo bash -s -- radis.client.com
```

It installs Docker, downloads the compiled image and the runtime bundle, loads the image, writes `.env`, opens
the firewall and starts everything. Install location `/opt/radis` (override `RADIS_DIR=`).

### How the code is protected

`tools/build-compiled.sh` compiles every server module with Cython to a native `.so` and removes the `.py`;
`Dockerfile.compiled` does this in a build stage and ships only the `.so` in the runtime image. So the container
holds the compiled server, the (client-side) React build, and config — **no server source**. A module that
cannot be compiled is left as source and **listed at build time** (`kept-as-source.txt`), so nothing is hidden
about what, if anything, stays readable.

**What this does and does not do.** It stops casual reading and copying of the source from the image or a
running container — the code-theft concern. It is **not** DRM: someone with **root on the host** can still run
the service, watch its traffic, and read `.env` (the DB key, secrets). On a machine you do not control, treat
secrets as exposed and rely on this to protect the *source*, not the running secrets.

## Files

- `install.sh` — one-command install from the unpacked package.
- `Dockerfile.compiled`, `tools/build-compiled.sh` — build the compiled, source-free image.
- `tools/make-release.sh` — build the hostable artifacts + the client one-liner.
- `tools/prod-setup.sh` — client-side bring-up from the pre-built image (used by the one-liner).
- `tools/client-install.sh.tmpl` — the installer template (URL + version baked in by make-release).

## Installing the update

```bash
cd ~/sentinel-agent-main && bash update.sh ~/radis-v9.31.0.zip --yes
```

Your existing `.env` is kept. These are new scripts; nothing changes until you use them.

## Tested

Run for real on the build machine (shell scripts in temporary trees; Docker, curl, systemctl, firewall tools as
recording / scripted stand-ins; `tar`, `gzip` and the `file://` downloads are real):

- `install.sh` brings the stack up and opens the firewall in one command; refuses outside the RADIS folder.
- `tools/build-compiled.sh` replaces `.py` with `.so`, keeps non-code assets, and the stripped tree **runs under
  Python** — proving the `.so` are real, importable modules with no source present.
- **A FastAPI app with a Pydantic request body and query params runs correctly from a Cython-compiled `.so`**
  with the source deleted — the part most likely to break under compilation.
- `tools/make-release.sh` produces the image tarball, the runtime bundle and the client `install.sh`; the build
  **refuses if any `.py` would ship** in the bundle, and the test confirms a planted source file does not.
- The generated `install.sh` **downloads (over real `file://` curl), loads the image, unpacks, writes `.env`
  with the domain and fresh secrets, opens the firewall and runs `docker compose up -d`** — the full client flow,
  end to end, with a domain and with auto-detected IP.

**Not tested here (no Docker daemon in the build environment):** the real `docker build` of `Dockerfile.compiled`,
the real `docker save`/`docker load`, and booting the **entire** compiled RADIS server. The compile mechanism and
a representative FastAPI module are proven; the full image build and first boot happen on your Docker host with
the exact commands above. Also untested: the compile of every one of the 481 server modules (a module that will
not compile is shipped as readable source and the build lists it — check that list on your first build).
