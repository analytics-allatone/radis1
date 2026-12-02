"""v9.3.1: one folder for agent builds - uploads land in src/binaries/releases, the current release is copied to
src/binaries/<file>, pre-9.3.1 uploads in the docker volume are moved in, the shipped linux_agent keeps its bytes."""
import asyncio
import hashlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytestmark = pytest.mark.skipif(os.getenv("WAF_IT_DB") != "1", reason="needs a scratch PostgreSQL (WAF_IT_DB=1)")


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def test_store_layout_publish_and_migration(tmp_path, monkeypatch):
    from agent_updates import releases as R
    from db.db import get_async_session, create_db_and_tables
    from models.agent_update_model import AgentReleases
    from sqlalchemy import delete, select

    bins = tmp_path / "binaries"
    legacy = tmp_path / "legacy"
    (legacy / "windows" / "9.2.1").mkdir(parents=True)
    bins.mkdir()
    monkeypatch.setattr(R, "BINARIES_DIR", str(bins))
    monkeypatch.setattr(R, "RELEASES_DIR", str(bins / "releases"))
    monkeypatch.setattr(R, "LEGACY_DIRS", (str(legacy),))
    old_exe = b"MZ" + b"old" * 100
    (bins / "window_agent.exe").write_bytes(b"MZ stale exe someone copied by hand")
    (legacy / "windows" / "9.2.1" / "window_agent.exe").write_bytes(old_exe)
    shipped = b"\x7fELF" + b"shipped-930" * 50
    (bins / "linux_agent").write_bytes(shipped)
    new_lin = b"\x7fELF" + b"uploaded-931" * 50

    async def go():
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(AgentReleases).where(AgentReleases.version.in_(["9.2.1", "9.3.0", "9.3.1"])))
            w = AgentReleases(os="windows", version="9.2.1", file_name="window_agent.exe", source="upload",
                              path=str(legacy / "windows" / "9.2.1" / "window_agent.exe"), sha256=_sha(old_exe), size=len(old_exe), is_current=True)
            l0 = AgentReleases(os="linux", version="9.3.0", file_name="linux_agent", source="bundled",
                               path=str(bins / "linux_agent"), sha256=_sha(shipped), size=len(shipped), is_current=True)
            db.add_all([w, l0])
            await db.commit()
            assert R.store_writable() is None
            out = await R.migrate_store(db)
            assert out["moved"] == 1 and "windows 9.2.1" in out["published"] and not out["errors"]
            await db.refresh(w)
            assert w.path == str(bins / "releases" / "windows" / "9.2.1" / "window_agent.exe")
            assert not (legacy / "windows" / "9.2.1" / "window_agent.exe").exists()
            assert (bins / "window_agent.exe").read_bytes() == old_exe          # installs now get the current release
            assert R.host_path(w.path) == "src/binaries/releases/windows/9.2.1/window_agent.exe"
            # a newer Linux upload becomes current: the shipped bytes are kept for the 9.3.0 row first
            dest = R.store_path("linux", "9.3.1", "linux_agent")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            open(dest, "wb").write(new_lin)
            l1 = AgentReleases(os="linux", version="9.3.1", file_name="linux_agent", source="upload", path=dest,
                               sha256=_sha(new_lin), size=len(new_lin), is_current=True)
            l0.is_current = False
            db.add(l1)
            await db.flush()
            assert await R.publish_row(db, l1) is None
            await db.commit()
            await db.refresh(l0)
            assert (bins / "linux_agent").read_bytes() == new_lin
            assert l0.path == str(bins / "releases" / "linux" / "9.3.0" / "linux_agent")
            assert open(l0.path, "rb").read() == shipped
            await db.execute(delete(AgentReleases).where(AgentReleases.id.in_([w.id, l0.id, l1.id])))
            await db.commit()

    asyncio.new_event_loop().run_until_complete(go())


def test_store_not_writable_names_the_fix(tmp_path, monkeypatch):
    from agent_updates import releases as R
    ro = tmp_path / "ro"
    ro.mkdir()
    os.chmod(ro, 0o500)
    monkeypatch.setattr(R, "BINARIES_DIR", str(ro))
    monkeypatch.setattr(R, "RELEASES_DIR", str(ro / "releases"))
    try:
        if os.geteuid() == 0:
            pytest.skip("root can write anywhere")
        msg = R.store_writable()
        assert msg and "fix-binaries-perms.sh" in msg
    finally:
        os.chmod(ro, 0o700)


def test_an_uploaded_release_survives_restart_and_update(tmp_path, monkeypatch):
    """v9.6.6: your own Linux build uploaded with the SAME version number as the shipped one was replaced by the
    shipped file at the first start after an update (update.sh copies the shipped linux_agent over
    src/binaries/linux_agent). An upload is never replaced now, across restarts and updates."""
    from agent_updates import releases as R
    from db.db import get_async_session, create_db_and_tables
    from models.agent_update_model import AgentReleases
    from sqlalchemy import delete, select

    bins = tmp_path / "binaries"
    bins.mkdir()
    monkeypatch.setattr(R, "BINARIES_DIR", str(bins))
    monkeypatch.setattr(R, "RELEASES_DIR", str(bins / "releases"))
    monkeypatch.setattr(R, "LEGACY_DIRS", ())
    ver = {"v": "97.6.2"}
    monkeypatch.setattr(R, "_detect_bundled_linux", lambda path: (ver["v"], "test"))
    shipped = b"\x7fELF" + b"shipped-962" * 50
    mine = b"\x7fELF" + b"our-own-build-962" * 50
    win = b"MZ" + b"windows-962" * 50
    (bins / "linux_agent").write_bytes(shipped)

    async def start(db):                       # what the server does at every start (main.py)
        await R.register_bundled(db)
        return await R.migrate_store(db)

    async def rows(db):
        return {(r.os, r.version): r for r in (await db.execute(select(AgentReleases).where(AgentReleases.version.like("97.%")))).scalars().all()}

    async def go():
        await create_db_and_tables()
        async with get_async_session() as db:
            await db.execute(delete(AgentReleases).where(AgentReleases.version.like("97.%")))
            await db.execute(AgentReleases.__table__.update().where(AgentReleases.os == "linux").values(is_current=False))
            await db.commit()
            # first start: the shipped build is the release
            await start(db)
            r = (await rows(db))[("linux", "97.6.2")]
            assert r.source == "bundled" and r.is_current and r.sha256 == _sha(shipped)
            await db.delete(r)
            await db.commit()
            # the admin uploads their own Linux build with the same version, and a Windows build; both current
            for os_, name, data in (("linux", "linux_agent", mine), ("windows", "window_agent.exe", win)):
                dest = R.store_path(os_, "97.6.2", name)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                open(dest, "wb").write(data)
                row = AgentReleases(os=os_, version="97.6.2", file_name=name, source="upload", path=dest, sha256=_sha(data), size=len(data),
                                    is_current=True, uploaded_by="admin@bank.in")
                db.add(row)
                await db.flush()
                assert await R.publish_row(db, row) is None
            await db.commit()
            assert (bins / "linux_agent").read_bytes() == mine

            async def check(what):
                rs = await rows(db)
                lin, w = rs[("linux", "97.6.2")], rs[("windows", "97.6.2")]
                assert (lin.source, lin.sha256, lin.is_current, lin.uploaded_by) == ("upload", _sha(mine), True, "admin@bank.in"), what
                assert lin.path == str(bins / "releases" / "linux" / "97.6.2" / "linux_agent") and open(lin.path, "rb").read() == mine, what
                assert (w.source, w.is_current) == ("upload", True) and open(w.path, "rb").read() == win, what
                assert (bins / "linux_agent").read_bytes() == mine and (bins / "window_agent.exe").read_bytes() == win, what   # what new installs download

            # a reboot / restart: nothing changes
            await start(db)
            await check("after a restart")
            # an update: update.sh copies the shipped linux_agent (same version) over src/binaries/linux_agent, then the server starts
            (bins / "linux_agent").write_bytes(shipped)
            out = await start(db)
            await check("after an update that ships the same agent version")
            assert not out["errors"] and R.STATS["bundled"]["kept_upload"] is True
            await start(db)
            await check("after the next restart")
            # an update that ships a NEWER agent: that one becomes current (as before), the uploads are still listed with their files
            ver["v"] = "97.7.0"
            newer = b"\x7fELF" + b"shipped-970" * 50
            (bins / "linux_agent").write_bytes(newer)
            await start(db)
            rs = await rows(db)
            assert rs[("linux", "97.7.0")].is_current and rs[("linux", "97.7.0")].source == "bundled"
            old = rs[("linux", "97.6.2")]
            assert (old.source, old.is_current, old.sha256) == ("upload", False, _sha(mine)) and open(old.path, "rb").read() == mine
            assert (bins / "linux_agent").read_bytes() == newer and (bins / "window_agent.exe").read_bytes() == win
            await db.execute(delete(AgentReleases).where(AgentReleases.version.like("97.%")))
            await db.commit()

    asyncio.new_event_loop().run_until_complete(go())
