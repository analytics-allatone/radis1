"""v9.25.2 - test this server's mail accounts from the command line, with the settings the container really has:

    docker exec radis python mailtest.py you@example.com

Lists every account (.env first, then the Gmail / Outlook 365 senders saved in the console), sends one test mail with
each, and prints the reason for each one that fails. Passwords are never printed. Exit code 0 when at least one sent.
"""
import asyncio
import sys

import system_mail


async def main(to: str) -> int:
    accs = await system_mail.accounts()
    for n in system_mail.env_notes():
        print(f"NOTE  {n}")
    if not accs:
        print(f"NONE  {system_mail.NO_ACCOUNT}")
        return 2
    good = 0
    for i, a in enumerate(accs, 1):
        p = system_mail.public(a)
        try:
            await system_mail.send_with(a, to, "RADIS test mail", f"Test mail from RADIS, sent with: {p['label']} ({p['sender']}).\n")
            good += 1
            print(f"SENT  {i}. {p['label']}  as {p['sender']}  via {p['server']}")
        except Exception as e:  # noqa: BLE001
            print(f"FAIL  {i}. {p['label']}  as {p['sender']}  via {p['server']}\n      {system_mail.explain(e)}")
    print(f"\n{good} of {len(accs)} account(s) sent the test mail to {to}." + (" Look in the inbox and the spam folder." if good else ""))
    return 0 if good else 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or "@" not in sys.argv[1]:
        print(__doc__)
        sys.exit(64)
    sys.exit(asyncio.run(main(sys.argv[1].strip())))
