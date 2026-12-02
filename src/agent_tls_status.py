"""v9.26.0 - how the agents are connected, for agent-tls.sh (run inside the RADIS container):

    docker exec radis python agent_tls_status.py

Prints one line per fact (key=value) and the agents that are online without encryption. Exit code 0 when no
agent that is online would be cut off by closing the plain port, 3 when at least one would, 1 on an error."""
import asyncio
import sys


async def main() -> int:
    from agents import transport as T
    from db.db import get_async_session
    async with get_async_session() as db:
        o = await T.overview(db)
    c = o["counts"]
    print(f"enabled={'yes' if o['enabled'] else 'no'}")
    print(f"tls_port={o['port']}")
    print(f"agents={c['total']}")
    print(f"encrypted={c['encrypted']}")
    print(f"not_encrypted={c['plain']}")
    print(f"not_reported={c['unknown']}")
    print(f"online_not_encrypted={c['online_not_encrypted']}")
    print(f"summary={c['total']} agents: {c['encrypted']} encrypted, {c['plain']} not encrypted, {c['unknown']} not reported "
          f"({c['online_not_encrypted']} online without encryption)")
    if o["problem"]:
        print(f"problem={o['problem']}")
    for a in o["agents"]:
        if a["online"] and a["transport"] != "tls":
            why = "" if a["can_switch"] else f"  (agent {a['agent_version'] or 'version unknown'}: update it to {o['min_agent_version']} first)"
            print(f"  online without encryption: {a['agent_name']}{why}")
    return 3 if c["online_not_encrypted"] else 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except Exception as e:  # noqa: BLE001
        print(f"error={type(e).__name__}: {e}")
        sys.exit(1)
