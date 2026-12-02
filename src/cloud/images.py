"""cloud/images.py — the OS images a WAF gateway VM can be launched from (v9.1).

Before v9.1 the launch dialogs listed Oracle Linux 9 / 8 platform images only. Now:

  * every platform image the region offers for the shape (Oracle Linux 7/8/9, Canonical
    Ubuntu 22.04 / 24.04, … and the compartment's custom images), grouped by OS family
    (operatingSystem + operatingSystemVersion), newest first inside a family;
  * Marketplace (App Catalog / Partner Image Catalog) images for CentOS Stream, Rocky Linux and
    AlmaLinux when the tenancy can list them: one family per listing, the newest resource
    versions as images, with whether the compartment is already SUBSCRIBED (a Marketplace
    image can only be launched after its terms were accepted → `subscribe()`).

Families that cannot run the gateway installer (Windows …) are listed but flagged
`supported: false` so the console can grey them out.
"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Optional

from cloud import oci

MARKETPLACE_FAMILIES = re.compile(r"\b(centos|rocky|alma)", re.I)
UNSUPPORTED = re.compile(r"windows|solaris|freebsd", re.I)
_PREFERRED = ("oracle linux", "canonical ubuntu", "ubuntu")

# listings change rarely and the catalogue is big: cache the per-account discovery
_CACHE: dict[str, tuple[float, list]] = {}
CACHE_SECONDS = 900


def family_label(os_name: str, version: str) -> str:
    name = (os_name or "").strip()
    if name.lower() == "canonical ubuntu":
        name = "Ubuntu"
    return f"{name} {version or ''}".strip()


def _version_key(v: str):
    """'9.4' → (9, 4); '24.04' → (24, 4); non-numeric parts sort last."""
    out = []
    for part in re.split(r"[.\-_]", str(v or "")):
        out.append((0, int(part)) if part.isdigit() else (1, part))
    return tuple(out)


def _version_desc(v: str):
    """Sort key putting the newest version first: numeric parts descending, text parts after."""
    return tuple((0, -n) if kind == 0 else (1, n) for kind, n in _version_key(v))


def _family_rank(os_name: str) -> int:
    n = (os_name or "").lower()
    for i, p in enumerate(_PREFERRED):
        if n.startswith(p):
            return i
    return len(_PREFERRED)


def supported(os_name: str) -> bool:
    return not UNSUPPORTED.search(os_name or "")


def group_platform(rows: list[dict]) -> list[dict]:
    """OCI image rows → families [{os, version, label, source: platform|custom, supported, images: [...]}]
    ordered Oracle Linux, Ubuntu, then the rest alphabetically; newest version first; newest
    image first inside a family."""
    fams: dict[tuple, dict] = {}
    for i in rows:
        if i.get("lifecycleState") not in (None, "AVAILABLE"):
            continue
        os_name, ver = i.get("operatingSystem") or "Custom", i.get("operatingSystemVersion") or ""
        custom = bool(i.get("compartmentId"))          # platform images have no compartment
        key = (os_name, ver, custom)
        f = fams.setdefault(key, {"os": os_name, "version": ver,
                                  "label": family_label(os_name, ver) + (" (custom images)" if custom else ""),
                                  "source": "custom" if custom else "platform", "supported": supported(os_name), "images": []})
        f["images"].append({"id": i["id"], "name": i.get("displayName"), "os": os_name, "version": ver,
                            "created": i.get("timeCreated"), "source": f["source"], "subscribed": True})
    for f in fams.values():
        f["images"].sort(key=lambda x: x.get("created") or "", reverse=True)
    return sorted(fams.values(), key=lambda f: (f["source"] == "custom", _family_rank(f["os"]), f["os"].lower(), _version_desc(f["version"])))


def group_marketplace(listings: list[dict], versions: dict[str, list[dict]], details: dict[tuple, dict],
                      subscriptions: list[dict], shape: Optional[str] = None, max_versions: int = 4) -> list[dict]:
    """Listings (already filtered to the wanted families) + their resource versions → families.
    `details[(listing_id, version)]` carries compatibleShapes for the shape filter (missing =
    no filtering). A family says `subscribed` per image; the console offers "Accept terms"
    for the others."""
    subs = {(s.get("listingId"), s.get("listingResourceVersion")) for s in subscriptions}
    sub_images = {s.get("listingResourceId") for s in subscriptions if s.get("listingResourceId")}
    out = []
    for lst in listings:
        lid = lst.get("listingId") or lst.get("id")
        imgs = []
        for v in versions.get(lid, [])[:max_versions]:
            ver = v.get("listingResourceVersion")
            d = details.get((lid, ver)) or {}
            shapes = d.get("compatibleShapes")
            if shape and shapes and shape not in shapes:
                continue
            img_id = v.get("listingResourceId") or d.get("listingResourceId")
            if not img_id:
                continue
            imgs.append({"id": img_id, "name": f"{lst.get('displayName')} {ver}".strip(), "os": lst.get("displayName"),
                         "version": ver, "created": v.get("timePublished"), "source": "marketplace", "listing_id": lid,
                         "publisher": lst.get("publisherName"),
                         "subscribed": (lid, ver) in subs or img_id in sub_images})
        if not imgs:
            continue
        out.append({"os": lst.get("displayName"), "version": "", "label": lst.get("displayName"), "source": "marketplace",
                    "listing_id": lid, "publisher": lst.get("publisherName"), "summary": lst.get("summary"),
                    "supported": supported(lst.get("displayName")), "images": imgs,
                    "needs_agreement": not all(i["subscribed"] for i in imgs)})
    return sorted(out, key=lambda f: f["label"].lower())


async def discover_marketplace(client: oci.OciClient, compartment_id: str, shape: Optional[str] = None,
                               cache_key: Optional[str] = None) -> tuple[list[dict], Optional[str]]:
    """Marketplace families for CentOS Stream / Rocky Linux / AlmaLinux (listings + newest
    versions + the compartment's subscriptions). Returns (families, note): the note explains
    why the list is empty / partial (no permission to read the catalogue, …) instead of
    failing the whole image lookup. Listings and versions are cached 15 min per account."""
    note = None
    key = cache_key or compartment_id
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        listings, versions, details = hit[1]
    else:
        try:
            all_listings = await client.list_app_catalog_listings()
        except oci.OciError as e:
            return [], (f"Marketplace images not listed: {e} — the RADIS user needs the policy "
                        "'read app-catalog-listing' (and 'manage app-catalog-listing' to accept terms)")
        listings = [x for x in all_listings if MARKETPLACE_FAMILIES.search(x.get("displayName") or "")
                    and not UNSUPPORTED.search(x.get("displayName") or "")]
        versions, details = {}, {}

        async def one(lst):
            lid = lst.get("listingId") or lst.get("id")
            try:
                vs = await client.list_app_catalog_listing_versions(lid)
            except oci.OciError:
                vs = []
            versions[lid] = vs
            for v in vs[:4]:
                try:
                    details[(lid, v.get("listingResourceVersion"))] = await client.get_app_catalog_listing_version(lid, v.get("listingResourceVersion"))
                except oci.OciError:
                    pass
        await asyncio.gather(*(one(x) for x in listings[:40]))
        _CACHE[key] = (time.time(), (listings, versions, details))
        if len(all_listings) >= 3000:
            note = "the Marketplace catalogue is very large — only the first 3000 listings were searched"
    try:
        subs = await client.list_app_catalog_subscriptions(compartment_id)
    except oci.OciError as e:
        subs = []
        note = f"could not read the Marketplace subscriptions of the compartment: {e}"
    return group_marketplace(listings, versions, details, subs, shape), note


def flat(families: list[dict]) -> list[dict]:
    """The old flat list (v9.0 consoles / scripts): every image with its family label."""
    return [{**i, "family": f["label"], "supported": f["supported"]} for f in families for i in f["images"]]


async def subscribe(client: oci.OciClient, compartment_id: str, listing_id: str, version: str) -> dict:
    """Accept the terms of a Marketplace image for the compartment: fetch the agreements
    (EULA + Oracle terms links + signature) and create the subscription. Returns the
    subscription row plus the links that were accepted."""
    agr = await client.get_app_catalog_agreements(listing_id, version)
    sub = await client.create_app_catalog_subscription(compartment_id, listing_id, version, agr)
    return {"subscription": sub, "eula_link": agr.get("eulaLink"), "oracle_terms_of_use_link": agr.get("oracleTermsOfUseLink"),
            "time_retrieved": agr.get("timeRetrieved")}


def clear_cache():
    _CACHE.clear()
