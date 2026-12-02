"""Patch jobs (v9.3): install updates, roll back an update, OS version upgrade.

schedule.py   maintenance windows (daily / weekly, HH:MM in an IANA time zone, length)
service.py    batches / jobs / schedules, the loop that sends the agent commands, consumes the
              agents' progress events, verifies after the reboot and raises PATCH-INSTALL-FAILED,
              PATCH-REBOOT-OVERDUE, OS-UPGRADE-FAILED
"""
