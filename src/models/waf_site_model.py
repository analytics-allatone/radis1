"""WAF site deployment tracking (v9.0).

WafSiteDeployState — one row per protected site: the last deployment summary RADIS
                     computed for it (live | partial | not_live | degraded | no_gateways,
                     see waf_engine/deployment.py) and since when the site has been NOT live
                     (`bad_since`). WAF-SITE-NOT-LIVE fires when `bad_since` is older than
                     the rule's minutes. Written by the detection sweep and whenever the
                     console reads a site's deployment; a row without a site is ignored.
"""
from sqlalchemy import Column, Integer, String, TIMESTAMP, func
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class WafSiteDeployState(Base):
    __tablename__ = "waf_site_deploy_state"

    site_id = Column(Integer, primary_key=True, autoincrement=False)
    status = Column(String(16), nullable=False)                    # live | partial | not_live | degraded | no_gateways
    status_since = Column(TIMESTAMP(timezone=True), nullable=False)  # when `status` was first seen
    bad_since = Column(TIMESTAMP(timezone=True))                   # not live (not_live / degraded) since; NULL = live enough
    detail = Column(JSONB)                                         # {"reason", "gateways": [{name, state, reason}]} at the last check
    checked_at = Column(TIMESTAMP(timezone=True), server_default=func.now())
