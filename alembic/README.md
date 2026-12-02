# Schema migrations

Development keeps `AUTO_CREATE_TABLES=true` so new models appear on restart.

Production sets `AUTO_CREATE_TABLES=false` and runs, from the repo root
(or `/app` inside the container):

    alembic upgrade head

For a database that already exists from the create_all era, stamp it first:

    alembic stamp 0001_baseline
    alembic upgrade head

After changing a model:

    alembic revision --autogenerate -m "describe change"
    # review the generated file in alembic/versions/, then
    alembic upgrade head

TimescaleDB hypertables, retention policies and performance indexes are applied
by `src/db/timescale.py` on every startup (idempotent) when `TIMESCALE_ENABLED=true`.
