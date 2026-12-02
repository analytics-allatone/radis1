# RADIS 9.15.2 — update-gateway.sh no longer gives up when the stop removes the container

9.15.2 changes only `gateway/update-gateway.sh` (and the version number). Server only; the gateway
program stays **9.14.0**; no database change. 9.15.2 contains 9.15.1 — read `UPGRADE-v9.15.1.md` for
the SSH key and the rest.

## What you reported

`bash update-gateway.sh` in `/opt/guardlynx-waf/gateway` ended again with *no container with name or
ID "sentinel-waf" found* / *could not stop the running gateway*.

**That output is from the old script that is still in that folder.** The corrected script prints a
different text at this step, and since 9.15.2 it prints its version as the first line under
"Switching": `(update-gateway.sh of 9.15.2)`. The script on a gateway host is only replaced at the
END of a successful update — and this host's update never got that far, so it still has the 9.13.0
script however often it is run. The new script has to be put there once.

## Put the new script on the host, then update

**Way 1 — copy the file.** `update-gateway.sh` is sent with this release. Copy it into
`/opt/guardlynx-waf/gateway/` on the gateway host (over the old one), then:

```bash
# bash, as root, on the gateway host
cd /opt/guardlynx-waf/gateway && grep -c "9.15.2" update-gateway.sh && bash update-gateway.sh
```

`grep` must print a number above 0; `0` means the old file is still there.

**Way 2 — take it from the console** (after the RADIS server is on 9.15.2):

```bash
# bash, as root, on the gateway host
cd /opt/guardlynx-waf/gateway && . /etc/sentinel-waf/gateway.env && curl -fsS -H "X-Gateway-Token: $TOKEN" "$URL/api/v1/waf-gateway/update-script" -o update-gateway.new && grep -q "9.15.2" update-gateway.new && mv -f update-gateway.new update-gateway.sh && bash update-gateway.sh
```

If `curl` answers 404, the server is not on 9.15.1 or later yet.

**Way 3 — the Update gateways button** (after the server update and the SSH key of 9.15.1): the script
it starts on the host fetches the console's script by itself.

Before any of them, check that the node is serving (the old script stopped its container each time
it was run; systemd should have started it again):

```bash
# bash, as root, on the gateway host
podman ps --format '{{.Names}}  {{.Image}}  {{.Status}}'; systemctl is-active container-sentinel-waf.service
```

## What 9.15.2 adds to the 9.15.1 fix

* The script no longer relies only on `systemctl is-active` to know that systemd runs the gateway: it
  also reads the label podman puts on such a container.
* If the container disappears on stop although nothing announced it, the script **goes on** with the
  old image kept for roll-back, instead of ending.
* It prints its version, so it is visible which script ran.

## Update the server

```bash
# bash, on the RADIS server (Linux)
cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.15.2.zip --yes
```

## Tested / not tested

* Run here: the real script by bash against stand-ins for podman and systemctl — the cases of 9.15.1
  plus: a container that vanishes on stop with no sign of systemd, and one recognised only by its
  label. The gateway script tests, the 9.15.0 / 9.15.1 tests and the installer tests pass (22).
  **The full agent, server and console suites were not run again for 9.15.2**; they ran for 9.15.1 and
  only this shell script and the version number changed since.
* Not run here: a real podman host with a real systemd unit. If the new script still stops at
  "Switching", send me the output from the line `(update-gateway.sh of 9.15.2)` on, together with:

```bash
# bash, as root, on the gateway host
systemctl is-active container-sentinel-waf.service; podman inspect -f '{{.HostConfig.AutoRemove}} {{index .Config.Labels "PODMAN_SYSTEMD_UNIT"}}' sentinel-waf
```
