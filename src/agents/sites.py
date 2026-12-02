"""One answer to "which site is this agent in?" (v9.3).

The Users page (RBAC) defines sites inside each organization and puts agents in them directly
(`agents.site_id`) or through their group (`agent_groups.site_id`). Before those existed, the
Vulnerabilities and Events-allowlist screens used the Location of the agent's asset in
Compliance -> Assets; that stays as the fallback for agents not assigned to a site.
"""
from __future__ import annotations

from sqlalchemy import select


async def agent_sites(db) -> dict[str, str]:
    """agent_name -> site name (RBAC site via the agent or its group, else the asset Location)."""
    from models.agent_model import Agents, AgentGroups
    from models.rbac_model import OrgSites
    from models.compliance_model import Assets
    site_name = {i: n for i, n in (await db.execute(select(OrgSites.id, OrgSites.name))).all()}
    group_site = {g: s for g, s in (await db.execute(select(AgentGroups.id, AgentGroups.site_id))).all() if s}
    out: dict[str, str] = {}
    for name, sid, gid in (await db.execute(select(Agents.agent_name, Agents.site_id, Agents.group_id))).all():
        sid = sid or group_site.get(gid)
        if sid and site_name.get(sid):
            out[name] = site_name[sid]
    for key, agent_name, loc in (await db.execute(select(Assets.asset_key, Assets.agent_name, Assets.location)
                                                  .where(Assets.location.isnot(None)))).all():
        n = agent_name or key
        if loc and n and n not in out:
            out[n] = loc
    return out
