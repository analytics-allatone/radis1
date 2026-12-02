# GuardLynx 9.6.3 — CAPTCHA (websites behind the WAF, and the GuardLynx login)

9.6.3 adds a CAPTCHA in two places. It needs the new **server**, and — for websites — the **WAF
gateways on 9.6.3** (they stay on 9.5.0 otherwise). Agents stay on 9.6.2. 9.6.3 contains 9.6.2.

## What you asked for, and what it does

| You asked | 9.6.3 |
|---|---|
| WAF: option to enable CAPTCHA | WAF → site → **Policy** → traffic rule **CAPTCHA challenge**. Off for every site until you switch it on and press **Apply changes**. |
| Enable CAPTCHA on the login page | The rule lists the pages that ask for it; the default is `/login`. Add more paths (`/account/*`) or `/*` for the whole site. |
| (same, for GuardLynx itself) | Settings → **Sign-in CAPTCHA** (administrators): off, always, or after N failed sign-ins from one address. |

## 1. CAPTCHA on a website behind the WAF

A visitor who opens one of the listed pages without a valid pass is sent to
`/.glx/captcha` on the same site, solves the CAPTCHA once, and is sent back to the page they
asked for. The pass is two cookies (`glxc_s`, `glxc_e`) that nginx checks by itself on every
request; it lasts 30 minutes by default (1 minute – 24 hours) and by default is bound to the
visitor's IP address.

Settings of the rule (Policy → CAPTCHA challenge → **configure**):

| Setting | Meaning |
|---|---|
| Pages that ask for the CAPTCHA | One path per line; `*` at the end matches everything below. Up to 50. |
| A solved CAPTCHA stays valid | Minutes until the visitor is asked again. |
| CAPTCHA | **GuardLynx picture** (built in, nothing loaded from outside), **Cloudflare Turnstile**, **hCaptcha** or **Google reCAPTCHA v2**. The three providers need the site key and secret key from your account with them; the secret key is stored encrypted and never shown again. |
| Ask again when the visitor's IP address changes | On by default. Switch it off for visitors on mobile networks whose address changes often. |
| Page heading / text | Optional wording on the challenge page. |

Things to know before switching it on:

* It asks only while the site is in **enforce** mode, and only on gateways running **9.6.3**.
  An older gateway keeps serving the site without the CAPTCHA; the WAF page shows a banner
  for the site that names that gateway.
* Clients on the site's **allow list** are never asked.
* The listed pages are protected for **every method**. A program that calls a protected path
  (a mobile app posting to `/login`, a monitoring probe, a payment callback) gets a `302` to
  the challenge instead of an answer. Put only pages that people open in a browser on the
  list, or put those clients on the allow list.
* If the login form is on one page and posts to another path, list both; the visitor solves
  it once for both.
* With a provider, **each gateway must reach the provider over HTTPS** to verify answers
  (`challenges.cloudflare.com`, `api.hcaptcha.com`, `www.google.com`). If it cannot, the
  visitor is told the check could not be verified and is not let in — unlike the console
  login below. The built-in picture needs no outbound access.
* The challenge page itself is limited to 30 requests per minute per address (burst 20).
* WAF → Logs → kind **CAPTCHA** shows, every 5 minutes with activity, how many challenges each
  gateway showed, how many were solved and how many failed. Redirects to the challenge appear
  in the traffic logs as `302`.

**What the built-in picture is and is not.** It is 5 characters drawn as distorted strokes
(no text in the page), signed, valid 3 minutes and usable once. It stops scripts that replay a
login form and simple bots. It does **not** stop character-recognition software or paid solving
services, and people who cannot see the picture cannot solve it — there is no audio version.
Where either matters, use Turnstile, hCaptcha or reCAPTCHA.

## 2. CAPTCHA on the GuardLynx login

Settings → **Sign-in CAPTCHA** (visible to administrators; Save / Cancel):

* **Off** (default) — as before.
* **Always** — every sign-in solves a CAPTCHA.
* **After failed sign-ins** — after N (1 – 20, default 3) wrong passwords from one address
  within 15 minutes, that address must solve a CAPTCHA. A successful sign-in resets it.

The same four CAPTCHAs are offered. The CAPTCHA is checked before the password; the API answers
`428` with the reason when it is missing or wrong. The existing limits on sign-in attempts stay
as they are, and two-step verification is unchanged.

Two deliberate choices you should know:

* With a provider, if the **GuardLynx server cannot reach the provider** (or its stored secret
  key cannot be decrypted), sign-in is **let through** rather than locking every user out of
  the console. With "always", an attacker who can block that connection therefore removes the
  CAPTCHA, not the password or the attempt limits.
* The count of failed sign-ins and the list of used pictures are kept in memory of each server
  process. With several worker processes the threshold is reached per process, and both are
  empty again after a restart.

## What you need to do

1. **Update the server.**

   ```bash
   # bash, on the GuardLynx server (Linux)
   cd ~/sentinel-agent-main && bash update.sh ~/sentinel-agent-v9.6.3.zip --yes
   ```

   Windows server (PowerShell, as Administrator): `Expand-Archive ..\guardlynx-server-update-v9.6.3.zip`
   as in `WINDOWS.md`. The update adds one table, `auth_settings` (Alembic `0019_v963`, additive).

2. **Update each WAF gateway** (only needed for the website CAPTCHA):

   ```bash
   # bash, on each gateway host, in the gateway folder
   sudo bash update-gateway.sh
   ```

   It downloads the package from the server, builds the image, switches over and rolls back by
   itself if the new container is not healthy. The gateway then reports 9.6.3 under WAF → Gateways.

3. WAF → the site → **Policy** → switch **CAPTCHA challenge** on → **configure** → **Apply changes**.
   Open the page in a private browser window to see the challenge.

4. Optional: Settings → **Sign-in CAPTCHA**.

## New in the API

`GET /login-captcha` (public), `GET|PUT /login-captcha/settings` (admin); `POST /login` accepts
`captcha_token` + `captcha_answer` or `captcha_response`. WAF rules have the new kind `captcha`
(one per site; `PATCH /waf/rules/{id}`, `PUT /waf/sites/{id}/policy`). Gateway logs have the new
kind `captcha`. See `API-REFERENCE.md`.

## What was tested, and what was not

**Run for real**, on Linux: nginx 1.24 with ModSecurity and the configuration GuardLynx
renders, together with the gateway's verifier — a protected page redirects to the challenge,
a wrong, expired or reused answer is refused, the right one sets the pass and the page opens,
the pass expires, a pass from another address is refused when bound, unlisted pages and
allow-listed clients are not asked, the challenge page is rate-limited. The console login with
the picture: off / always / after failures, wrong answer, reused picture, settings API and its
access control. The provider modes were run against a stand-in for the provider's verify
service. The migration was run on PostgreSQL 16. Screens were checked at 1440 and 390 px in
light and dark.

**Not run here — please treat as untested until you try them:**

* The **gateway container** itself (image build, `update-gateway.sh` from 9.5.0 to 9.6.3): the
  gateway agent and nginx were run directly, not inside the container image.
* **Live Cloudflare Turnstile, hCaptcha and Google reCAPTCHA**: this environment cannot reach
  them. The request and response formats follow their documentation.
* Several gateways behind one address (the pass and the picture are signed with a per-site key
  all gateways share, so a visitor may change gateway; this was not run with two gateways).
* Sites whose login is a single-page application calling an API path, and non-browser clients
  (see "Things to know").
* A Windows GuardLynx server.
