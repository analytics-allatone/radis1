"""Minimal async ACME (RFC 8555) client for the WAF certificate manager.

Supports Let's Encrypt (production/staging) or any ACME CA (step-ca, an
enterprise PKI with ACME, Pebble for tests). Account keys are ECDSA P-256 (ES256).

Flow, split in two so DNS-01 can pause for a human to publish TXT records:

    order = await client.begin(domains, challenge)   # new order + challenge material
    ... publish http-01 tokens / dns-01 TXT records ...
    pem   = await client.complete(order, csr_der)     # answer, poll, finalise, download
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Optional

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

LETSENCRYPT = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


class AcmeError(RuntimeError):
    pass


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int_b64(n: int, length: int = 32) -> str:
    return b64(n.to_bytes(length, "big"))


def new_account_key() -> str:
    k = ec.generate_private_key(ec.SECP256R1())
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


@dataclass
class Order:
    url: str
    finalize: str
    authorizations: list[str]
    status: str
    # [{domain, type, token, url, key_authorization, dns_name, dns_value}]
    challenges: list[dict] = field(default_factory=list)


class AcmeClient:
    def __init__(self, directory: str, account_key_pem: str, account_url: Optional[str] = None,
                 email: Optional[str] = None, verify: Optional[str | bool] = None,
                 timeout: float = 30.0, poll_seconds: float = 2.0, poll_attempts: int = 60):
        self.directory_url = directory
        self.key = serialization.load_pem_private_key(account_key_pem.encode(), password=None)
        self.account_url = account_url
        self.email = email
        if verify is None:                                   # custom CA bundle for internal ACME CAs
            verify = os.getenv("ACME_CA_BUNDLE") or True
        self.http = httpx.AsyncClient(verify=verify, timeout=timeout,
                                      headers={"User-Agent": "GuardLynx-WAF-ACME/1.0"})
        self.dir: dict = {}
        self._nonce: Optional[str] = None
        self.poll_seconds = poll_seconds
        self.poll_attempts = poll_attempts

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.http.aclose()

    # ── JOSE ────────────────────────────────────────────────────────────────
    @property
    def jwk(self) -> dict:
        n = self.key.public_key().public_numbers()
        return {"crv": "P-256", "kty": "EC", "x": _int_b64(n.x), "y": _int_b64(n.y)}

    @property
    def thumbprint(self) -> str:
        j = json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()
        return b64(hashlib.sha256(j).digest())

    def _sign(self, protected: dict, payload) -> dict:
        p64 = b64(json.dumps(protected).encode())
        pl64 = "" if payload is None else b64(json.dumps(payload).encode())
        der = self.key.sign(f"{p64}.{pl64}".encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return {"protected": p64, "payload": pl64, "signature": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}

    async def _directory(self):
        if not self.dir:
            r = await self.http.get(self.directory_url)
            if r.status_code != 200:
                raise AcmeError(f"ACME directory {self.directory_url} returned HTTP {r.status_code}")
            self.dir = r.json()

    async def _new_nonce(self) -> str:
        r = await self.http.head(self.dir["newNonce"])
        n = r.headers.get("Replay-Nonce")
        if not n:
            raise AcmeError("ACME server returned no nonce")
        return n

    async def _post(self, url: str, payload, use_jwk: bool = False, accept: Optional[str] = None,
                    retries: int = 3) -> httpx.Response:
        await self._directory()
        for attempt in range(retries):
            nonce = self._nonce or await self._new_nonce()
            self._nonce = None
            prot = {"alg": "ES256", "nonce": nonce, "url": url}
            if use_jwk or not self.account_url:
                prot["jwk"] = self.jwk
            else:
                prot["kid"] = self.account_url
            headers = {"Content-Type": "application/jose+json"}
            if accept:
                headers["Accept"] = accept
            r = await self.http.post(url, content=json.dumps(self._sign(prot, payload)), headers=headers)
            self._nonce = r.headers.get("Replay-Nonce")
            if r.status_code == 400 and "badNonce" in r.text and attempt < retries - 1:
                continue
            if r.status_code >= 400:
                try:
                    p = r.json()
                    detail = p.get("detail") or p.get("type")
                    sub = "; ".join(f"{x.get('identifier', {}).get('value', '')}: {x.get('detail')}"
                                    for x in p.get("subproblems", []) or [])
                except ValueError:
                    detail, sub = r.text[:300], ""
                raise AcmeError(f"{detail}{' — ' + sub if sub else ''} (HTTP {r.status_code})")
            return r
        raise AcmeError("ACME server kept rejecting nonces")

    async def _get(self, url: str) -> dict:          # POST-as-GET
        return (await self._post(url, None)).json()

    # ── account ─────────────────────────────────────────────────────────────
    async def register(self) -> str:
        await self._directory()
        payload = {"termsOfServiceAgreed": True}
        if self.email:
            payload["contact"] = [f"mailto:{self.email}"]
        r = await self._post(self.dir["newAccount"], payload, use_jwk=True)
        self.account_url = r.headers.get("Location")
        if not self.account_url:
            raise AcmeError("ACME server did not return an account URL")
        return self.account_url

    # ── order ───────────────────────────────────────────────────────────────
    def _material(self, domain: str, ch: dict) -> dict:
        ka = f"{ch['token']}.{self.thumbprint}"
        item = {"domain": domain, "type": ch["type"], "token": ch["token"], "url": ch["url"],
                "key_authorization": ka}
        if ch["type"] == "dns-01":
            item["dns_name"] = f"_acme-challenge.{domain[2:] if domain.startswith('*.') else domain}"
            item["dns_value"] = b64(hashlib.sha256(ka.encode()).digest())
        return item

    async def _load_challenges(self, authz_urls: list[str], ctype: str) -> list[dict]:
        out = []
        for a in authz_urls:
            az = await self._get(a)
            domain = ("*." if az.get("wildcard") else "") + az["identifier"]["value"]
            if az["status"] == "valid":
                continue
            ch = next((c for c in az.get("challenges", []) if c["type"] == ctype), None)
            if not ch:
                offered = ", ".join(c["type"] for c in az.get("challenges", []))
                raise AcmeError(f"{domain}: CA does not offer {ctype} (offers {offered})"
                                + (" — wildcard names need dns-01" if domain.startswith("*.") else ""))
            out.append({**self._material(domain, ch), "authz": a})
        return out

    async def begin(self, domains: list[str], challenge: str = "http-01") -> Order:
        if not self.account_url:
            await self.register()
        await self._directory()
        r = await self._post(self.dir["newOrder"],
                             {"identifiers": [{"type": "dns", "value": d} for d in domains]})
        o = r.json()
        order = Order(url=r.headers["Location"], finalize=o["finalize"],
                      authorizations=o["authorizations"], status=o["status"])
        order.challenges = await self._load_challenges(order.authorizations, challenge)
        return order

    async def resume(self, order_url: str, challenge: str) -> Order:
        o = await self._get(order_url)
        order = Order(url=order_url, finalize=o["finalize"], authorizations=o["authorizations"],
                      status=o["status"])
        order.challenges = await self._load_challenges(order.authorizations, challenge)
        return order

    async def _poll(self, url: str, done: tuple, fail: tuple, what: str) -> dict:
        for _ in range(self.poll_attempts):
            body = await self._get(url)
            if body.get("status") in done:
                return body
            if body.get("status") in fail:
                errs = [c.get("error", {}).get("detail") for c in body.get("challenges", []) if c.get("error")]
                err = body.get("error", {}).get("detail") if isinstance(body.get("error"), dict) else None
                raise AcmeError(f"{what} {body.get('status')}: {'; '.join(x for x in errs + [err] if x) or 'no detail'}")
            await asyncio.sleep(self.poll_seconds)
        raise AcmeError(f"timed out waiting for {what}")

    async def complete(self, order: Order, csr_der: bytes) -> str:
        """Tell the CA the challenges are ready, wait for validation, finalise
        with the CSR and download the PEM chain (leaf first)."""
        for c in order.challenges:
            await self._post(c["url"], {})
        for c in order.challenges:
            await self._poll(c["authz"], ("valid",), ("invalid", "revoked", "deactivated", "expired"),
                             f"validation of {c['domain']}")
        o = await self._poll(order.url, ("ready", "valid"), ("invalid",), "order")
        if o["status"] == "ready":
            await self._post(order.finalize, {"csr": b64(csr_der)})
            o = await self._poll(order.url, ("valid",), ("invalid",), "certificate issuance")
        r = await self._post(o["certificate"], None, accept="application/pem-certificate-chain")
        return r.text
