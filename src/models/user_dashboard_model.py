from sqlalchemy import Column, Integer, String, DateTime, func, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from db.base import Base


class UserDashboards(Base):
    """Per-user widget board layout. One row per (user, board)."""
    __tablename__ = "user_dashboards"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    board = Column(String(64), nullable=False, default="home")
    # {"version": 1, "widgets": [{"i": "...", "type": "...", "x":0,"y":0,"w":4,"h":3, "settings": {...}}]}
    layout = Column(JSONB, nullable=False, default=dict)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (UniqueConstraint("user_id", "board", name="uq_user_board"),)
