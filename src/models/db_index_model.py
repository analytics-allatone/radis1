"""models/db_index_model.py — v9.5.3 index builds (Administration → Database).

One row per attempt to build an index the application declares (db/indexes.py): when it started and
finished, how long it took, and the PostgreSQL error when it failed. The Database page shows the last
attempt of every index; nothing else reads this table.
"""
from sqlalchemy import BigInteger, Column, DateTime, Float, Index, String, Text
from sqlalchemy.sql import func

from db.base import Base


class DbIndexBuilds(Base):
    __tablename__ = "db_index_builds"

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    index_name = Column(String(128), nullable=False)
    table_name = Column(String(128), nullable=False)
    # building | done | failed | skipped (an equivalent index already exists)
    state = Column(String(16), nullable=False, default="building")
    method = Column(String(32))                # concurrently | per_chunk (TimescaleDB) | plain
    rows_estimate = Column(BigInteger)         # table rows when the build started (pg_class.reltuples)
    started_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    finished_at = Column(DateTime(timezone=True))
    seconds = Column(Float)
    error = Column(Text)
    started_by = Column(String(255))           # "startup" or the console user who pressed Build

    __table_args__ = (Index("ix_db_index_builds_name_started", "index_name", "started_at"),)
