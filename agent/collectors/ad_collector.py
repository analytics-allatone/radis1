"""
collectors/ad_collector.py — Active Directory monitoring (v9.1.1, Windows).

Role detection (detect_role): Win32_ComputerSystem.DomainRole 4/5 = domain
controller (events + directory snapshot), domain member with the RSAT
ActiveDirectory module = snapshot only (remote directory queries), domain
member without RSAT = off with the message "install RSAT: Active Directory
module (Add-WindowsCapability -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0)",
workgroup = off. AD_MONITOR=1 in the agent's environment / .env forces the
collector on (useful on a member with RSAT); AD_MONITOR=0 turns it off on a DC.
Started by auth_collector.create_auth_collector so agent.py needs no new line.
The agent must run as LOCAL SYSTEM (the installer's service) on the DC: that
account reads the Security log and queries the directory without stored
credentials.

Two parts, both best-effort and bounded:

  1. Security log events beyond what auth_collector reads (it keeps 4624/4625/
     4634/4648/4720/4726/4738 as plain auth events). This collector reads, with
     the same pywin32 event-log reader and de-duplicated by RecordNumber, the
     standard AD audit categories. Event ids and their fields follow Microsoft's
     "Advanced security audit policy settings" reference (learn.microsoft.com →
     Windows security → Auditing, pages "Event 47xx"), verified 2026-11 on
     learn.microsoft.com/windows/security/threat-protection/auditing/
     basic-audit-account-management (4720-4764 account / group management):
        account    4720 4722 4723 4724 4725 4726 4738 4740 4767 4741 4742 4743
                   4765 4766 (SID history) 4794 (DSRM password)
        group      4728 4729 4732 4733 4756 4757 (privileged groups flagged)
        kerberos   4768 4769 4771 4772 (encryption type, pre-auth), 4776 NTLM,
                   4648 explicit credentials, 4672 special privileges
        object     4662 (DS-Replication-Get-Changes* → DCSync), 5136 5137 5141
                   (needs the "Directory Service Changes" audit subcategory;
                   5136 on groupPolicyContainer = GPO change)
        policy     4713 4719 (audit policy), 1102 (log cleared)
     Every event is one `ad_event` on the wire (`identity_category` account|
     group|kerberos|policy|object|dc) with the subject / target split out and
     the raw named fields under `detail`. The same parser accepts the
     positional StringInserts of the classic API and the named EventData of
     the XML shape (parse_event_data / parse_xml_event).

  2. A directory snapshot every 6 h (`ad_inventory` event): users (enabled,
     last logon, password age, never-expires, reversible, DES/RC4-only, no
     pre-auth = AS-REP roastable, SPN on a user = Kerberoastable, adminCount,
     stale > 90 d, locked), privileged group members, computers, password /
     lockout policy and fine-grained policies, trusts, DCs, FSMO roles,
     replication partners (Get-ADReplicationPartnerMetadata -Target <dc>
     -Partition *: LastReplicationSuccess / LastReplicationAttempt /
     LastReplicationResult / ConsecutiveReplicationFailures — cmdlet reference
     learn.microsoft.com/powershell/module/activedirectory/
     get-adreplicationpartnermetadata, verified 2026-11; `repadmin /showrepl
     /csv` as the fallback), dcdiag /q, SYSVOL / DFSR state, DNS scavenging,
     krbtgt password age, AdminSDHolder ACL hash, GPOs (Get-GPO -All).
     PowerShell with the ActiveDirectory module when present, else ADSI through
     System.DirectoryServices; both scripts produce the same JSON which
     build_snapshot() turns into counts, per-object findings and a summary.
     The users list is capped at MAX_USERS (counts are always complete).

Console commands (utils/commands.py registry, see identity_commands.py):
  ad_snapshot        collect and send the snapshot now
  ad_disable_user    {user}                     Disable-ADAccount
  ad_enable_user     {user}                     Enable-ADAccount
  ad_unlock_user     {user}                     Unlock-ADAccount
  ad_reset_password  {user, new_password, must_change?}  Set-ADAccountPassword
                     -Reset (+ ChangePasswordAtLogon); the password is never
                     logged and never echoed back
Every PowerShell run is at BELOW_NORMAL priority; the snapshot changes nothing
in the directory.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

SNAPSHOT_INTERVAL = 6 * 3600.0
SNAPSHOT_START_DELAY = 120.0
POLL_SECONDS = 5.0
MAX_RECORDS_PER_POLL = 5000
MAX_USERS = 20_000
MAX_COMPUTERS = 20_000
STALE_DAYS = 90
SCHEMA = 1

PRIVILEGED_GROUPS = {"domain admins", "enterprise admins", "schema admins", "administrators",
                     "account operators", "backup operators", "dnsadmins", "server operators",
                     "print operators", "group policy creator owners", "enterprise key admins", "key admins"}
# well-known RIDs of the built-in privileged groups (the SID is in the event even when the name is localised)
PRIVILEGED_RIDS = {"512": "Domain Admins", "519": "Enterprise Admins", "518": "Schema Admins",
                   "544": "Administrators", "548": "Account Operators", "551": "Backup Operators",
                   "549": "Server Operators", "550": "Print Operators", "520": "Group Policy Creator Owners",
                   "526": "Key Admins", "527": "Enterprise Key Admins"}
DCSYNC_GUIDS = {"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
                "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set"}
KRB_ETYPE = {"0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5", "0x11": "AES128", "0x12": "AES256",
             "0x17": "RC4-HMAC", "0x18": "RC4-HMAC-EXP", "0xffffffff": "none"}
KRB_STATUS = {"0x0": "success", "0x6": "unknown user", "0x7": "unknown service", "0xc": "policy", "0x12": "account disabled, locked or expired",
              "0x17": "password expired", "0x18": "bad password", "0x19": "pre-authentication required",
              "0x1b": "server principal not valid", "0x1f": "integrity check failed", "0x20": "ticket expired",
              "0x25": "clock skew", "0x3e": "no response from KDC / wrong realm"}
PREAUTH = {"0": "none", "2": "PA-ENC-TIMESTAMP", "11": "PA-ETYPE-INFO", "15": "PA-PK-AS-REP (smart card)",
           "16": "PA-PK-AS-REQ", "17": "PA-PK-AS-REP", "19": "PA-ETYPE-INFO2", "20": "PA-SVR-REFERRAL-INFO",
           "138": "PA-ENCRYPTED-CHALLENGE", "-": "-"}

# what each event means: (identity_category, action, severity, description)
EVENT_MAP = {
    4720: ("account", "user_created", "high", "A user account was created"),
    4722: ("account", "user_enabled", "medium", "A user account was enabled"),
    4723: ("account", "password_change_attempt", "low", "An attempt was made to change an account's password"),
    4724: ("account", "password_reset", "high", "An attempt was made to reset an account's password"),
    4725: ("account", "user_disabled", "medium", "A user account was disabled"),
    4726: ("account", "user_deleted", "high", "A user account was deleted"),
    4738: ("account", "user_changed", "medium", "A user account was changed"),
    4740: ("account", "lockout", "high", "A user account was locked out"),
    4767: ("account", "unlock", "medium", "A user account was unlocked"),
    4741: ("account", "computer_created", "medium", "A computer account was created"),
    4742: ("account", "computer_changed", "low", "A computer account was changed"),
    4743: ("account", "computer_deleted", "medium", "A computer account was deleted"),
    4765: ("account", "sidhistory_added", "critical", "SID History was added to an account"),
    4766: ("account", "sidhistory_add_failed", "high", "An attempt to add SID History to an account failed"),
    4794: ("dc", "dsrm_password_set", "critical", "An attempt was made to set the Directory Services Restore Mode administrator password"),
    4728: ("group", "member_added", "medium", "A member was added to a security-enabled global group"),
    4729: ("group", "member_removed", "medium", "A member was removed from a security-enabled global group"),
    4732: ("group", "member_added", "medium", "A member was added to a security-enabled local group"),
    4733: ("group", "member_removed", "medium", "A member was removed from a security-enabled local group"),
    4756: ("group", "member_added", "medium", "A member was added to a security-enabled universal group"),
    4757: ("group", "member_removed", "medium", "A member was removed from a security-enabled universal group"),
    4768: ("kerberos", "tgt_request", "info", "A Kerberos authentication ticket (TGT) was requested"),
    4769: ("kerberos", "tgs_request", "info", "A Kerberos service ticket was requested"),
    4771: ("kerberos", "preauth_failed", "medium", "Kerberos pre-authentication failed"),
    4772: ("kerberos", "tgt_request_failed", "medium", "A Kerberos authentication ticket request failed"),
    4776: ("kerberos", "ntlm_validation", "info", "The computer attempted to validate the credentials for an account (NTLM)"),
    4648: ("kerberos", "explicit_credentials", "medium", "A logon was attempted using explicit credentials"),
    4672: ("kerberos", "special_privileges", "low", "Special privileges assigned to new logon"),
    4662: ("object", "directory_access", "info", "An operation was performed on an Active Directory object"),
    5136: ("object", "object_modified", "medium", "A directory service object was modified"),
    5137: ("object", "object_created", "medium", "A directory service object was created"),
    5141: ("object", "object_deleted", "high", "A directory service object was deleted"),
    4713: ("policy", "kerberos_policy_changed", "high", "Kerberos policy was changed"),
    4719: ("policy", "audit_policy_changed", "high", "System audit policy was changed"),
    1102: ("policy", "log_cleared", "critical", "The audit log was cleared"),
}

# positional StringInserts (classic ReadEventLog API) → the EventData names of the XML shape
_TARGET_FIRST = ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName",
                 "SubjectDomainName", "SubjectLogonId", "PrivilegeList"]
_SUBJECT_FIRST = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"]
_GROUP = ["MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid",
          "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"]
_DS = ["OpCorrelationID", "AppCorrelationID", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
       "DSName", "DSType", "ObjectDN", "ObjectGUID", "ObjectClass", "AttributeLDAPDisplayName", "AttributeSyntaxOID",
       "AttributeValue", "OperationType"]
FIELDS = {
    4720: _TARGET_FIRST + ["SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath",
                           "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
                           "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters",
                           "SidHistory", "LogonHours"],
    4722: _TARGET_FIRST, 4723: _TARGET_FIRST, 4724: _TARGET_FIRST, 4725: _TARGET_FIRST, 4726: _TARGET_FIRST,
    4738: ["Dummy", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
           "SubjectLogonId", "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath",
           "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
           "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters", "SidHistory", "LogonHours"],
    4740: ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"],
    4767: _TARGET_FIRST,
    4741: _TARGET_FIRST + ["SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath",
                           "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
                           "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters",
                           "SidHistory", "LogonHours", "DnsHostName", "ServicePrincipalNames"],
    4742: ["Dummy", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName",
           "SubjectLogonId", "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath",
           "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
           "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters", "SidHistory",
           "LogonHours", "DnsHostName", "ServicePrincipalNames"],
    4743: _TARGET_FIRST,
    4765: _TARGET_FIRST + ["SourceSid", "SidHistory"], 4766: _TARGET_FIRST + ["SourceSid", "SidHistory"],
    4794: _SUBJECT_FIRST + ["Workstation", "Status"],
    4728: _GROUP, 4729: _GROUP, 4732: _GROUP, 4733: _GROUP, 4756: _GROUP, 4757: _GROUP,
    4768: ["TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid", "TicketOptions", "Status",
           "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"],
    4769: ["TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType",
           "IpAddress", "IpPort", "Status", "LogonGuid", "TransmittedServices"],
    4771: ["TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress", "IpPort",
           "CertIssuerName", "CertSerialNumber", "CertThumbprint"],
    4772: ["TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "Status"],
    4776: ["PackageName", "TargetUserName", "Workstation", "Status"],
    4648: _SUBJECT_FIRST + ["LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName",
                            "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort"],
    4672: _SUBJECT_FIRST + ["PrivilegeList"],
    4662: _SUBJECT_FIRST + ["ObjectServer", "ObjectType", "ObjectName", "OperationType", "HandleId", "AccessList",
                            "AccessMask", "Properties", "AdditionalInfo", "AdditionalInfo2"],
    5136: _DS, 5137: _DS[:11], 5141: _DS[:11] + ["TreeDelete"],
    4713: _SUBJECT_FIRST + ["KerberosPolicyChange"],
    4719: _SUBJECT_FIRST + ["CategoryId", "SubcategoryId", "SubcategoryGuid", "AuditPolicyChanges"],
    1102: _SUBJECT_FIRST,
}
INTERESTING_IDS = set(EVENT_MAP)


# ── event parsing ──────────────────────────────────────────────────────────
def strings_to_data(eid: int, strings: list) -> dict:
    """Positional StringInserts of the classic event-log API → named EventData."""
    names = FIELDS.get(eid) or []
    data = {}
    for i, v in enumerate(strings or []):
        key = names[i] if i < len(names) else f"Data{i}"
        data[key] = v if v is not None else ""
    return data


def _clean(v) -> Optional[str]:
    if v is None:
        return None
    s = str(v).strip()
    return None if s in ("", "-") else s


def _lower(v) -> str:
    return (v or "").strip().lower()


def _group_name(name: Optional[str]) -> str:
    """'CORP\\Domain Admins' or 'CN=Domain Admins,CN=Users,DC=…' → 'domain admins'."""
    n = _lower(name)
    if n.startswith("cn="):
        n = n[3:].split(",")[0]
    if "\\" in n:
        n = n.split("\\")[-1]
    return n


def is_privileged_group(name: Optional[str], sid: Optional[str] = None) -> Optional[str]:
    """The canonical privileged-group name when `name` / `sid` denotes one, else None."""
    rid = (sid or "").rsplit("-", 1)[-1] if sid else ""
    if rid in PRIVILEGED_RIDS:
        return PRIVILEGED_RIDS[rid]
    n = _group_name(name)
    if n in PRIVILEGED_GROUPS:
        return n.title() if n != "dnsadmins" else "DnsAdmins"
    return None


def _hex(v) -> str:
    s = _lower(v)
    if not s:
        return ""
    if s.startswith("0x"):
        try:
            return hex(int(s, 16))
        except ValueError:
            return s
    try:
        return hex(int(s))
    except ValueError:
        return s


def _dcsync_rights(properties: Optional[str]) -> list[str]:
    found = []
    for guid, name in DCSYNC_GUIDS.items():
        if guid in _lower(properties):
            found.append(name)
    return found


def build_event(eid: int, data: dict, ts: str, record_number: Optional[int] = None,
                computer: Optional[str] = None, domain: Optional[str] = None) -> Optional[dict]:
    """One identity event from the named EventData of event `eid`; None for ids not monitored."""
    m = EVENT_MAP.get(eid)
    if not m:
        return None
    cat, action, severity, description = m
    g = lambda k: _clean(data.get(k))  # noqa: E731
    outcome = "success"
    detail: dict = {}
    subject_user, subject_sid = g("SubjectUserName"), g("SubjectUserSid")
    subject_domain = g("SubjectDomainName")
    target_user, target_sid, target_domain = g("TargetUserName"), g("TargetSid"), g("TargetDomainName")
    target_group = target_object = None
    source_ip = None
    privileged = None

    if cat == "group":
        target_group = target_user                              # the group is the "target" of these events
        target_user, target_sid = g("MemberName"), g("MemberSid")
        privileged = is_privileged_group(target_group, g("TargetSid"))
        detail["group_sid"] = g("TargetSid")
        detail["privileged"] = bool(privileged)
        if privileged:
            detail["privileged_group"] = privileged
            severity = "critical" if action == "member_added" else "high"
    elif eid == 4740:
        detail["caller_computer"] = target_domain
        target_domain = None
    elif eid in (4765, 4766):
        detail["source_sid"] = g("SourceSid")
        detail["sid_history"] = g("SidHistory")
        outcome = "failure" if eid == 4766 else "success"
    elif eid == 4794:
        detail["workstation"] = g("Workstation")
        detail["status"] = _hex(g("Status"))
        outcome = "success" if detail["status"] in ("", "0x0") else "failure"
    elif eid in (4768, 4769, 4771, 4772):
        status = _hex(g("Status"))
        etype = _hex(g("TicketEncryptionType"))
        pre = g("PreAuthType")
        source_ip = (g("IpAddress") or "").replace("::ffff:", "") or None
        detail.update({"status": status, "status_text": KRB_STATUS.get(status, status),
                       "service": g("ServiceName"), "service_sid": g("ServiceSid"),
                       "ticket_options": g("TicketOptions"), "port": g("IpPort")})
        if etype:
            detail["encryption"] = etype
            detail["encryption_name"] = KRB_ETYPE.get(etype, etype)
            detail["rc4"] = etype in ("0x17", "0x18")
            detail["des"] = etype in ("0x1", "0x3")
        if pre is not None:
            detail["preauth_type"] = pre
            detail["preauth_name"] = PREAUTH.get(pre, pre)
        if eid in (4771, 4772) or (status and status != "0x0"):
            outcome = "failure"
        if eid == 4768 and outcome == "success" and pre == "0":
            detail["asrep_roastable"] = True                   # TGT issued without pre-authentication
            severity = "high"
        if eid == 4769:
            svc = _lower(detail.get("service"))
            detail["service_is_user"] = bool(svc) and not svc.endswith("$") and svc != "krbtgt" and not svc.startswith("krbtgt/")
            if detail.get("rc4") and detail["service_is_user"] and outcome == "success":
                detail["kerberoast_candidate"] = True
                severity = "medium"
        if eid in (4768, 4771) and detail.get("rc4") and outcome == "success":
            severity = "low" if severity == "info" else severity
        if eid == 4771 and status == "0x18":
            detail["bad_password"] = True
    elif eid == 4776:
        status = _hex(g("Status"))
        detail.update({"package": g("PackageName"), "workstation": g("Workstation"), "status": status,
                       "status_text": {"0x0": "success", "0xc000006a": "bad password", "0xc0000064": "unknown user",
                                       "0xc0000234": "account locked", "0xc0000072": "account disabled",
                                       "0xc000006f": "outside logon hours", "0xc0000070": "workstation restriction",
                                       "0xc0000071": "password expired", "0xc0000193": "account expired"}.get(status, status)})
        outcome = "success" if status in ("", "0x0") else "failure"
        if outcome == "failure":
            severity = "medium"
    elif eid == 4648:
        detail.update({"target_server": g("TargetServerName"), "target_info": g("TargetInfo"),
                       "process": g("ProcessName"), "process_id": g("ProcessId"), "port": g("IpPort")})
        source_ip = (g("IpAddress") or "").replace("::ffff:", "") or None
    elif eid == 4672:
        privs = [p.strip() for p in re.split(r"[\s,]+", g("PrivilegeList") or "") if p.strip()]
        detail["privileges"] = privs[:40]
        target_user, target_sid, target_domain = subject_user, subject_sid, subject_domain
    elif eid == 4662:
        rights = _dcsync_rights(g("Properties"))
        target_object = g("ObjectName")
        detail.update({"object_type": g("ObjectType"), "object_server": g("ObjectServer"), "operation": g("OperationType"),
                       "access_mask": _hex(g("AccessMask")), "access_list": g("AccessList"), "properties": (g("Properties") or "")[:600]})
        if rights:
            detail["dcsync"] = True
            detail["replication_rights"] = rights
            # a DC's own machine account replicating is normal; anything else is DCSync
            detail["subject_is_machine"] = bool(subject_user) and subject_user.endswith("$")
            severity = "info" if detail["subject_is_machine"] else "critical"
            action = "replication_access"
        else:
            return None                                        # 4662 is far too noisy to keep otherwise
    elif cat == "object":
        target_object = g("ObjectDN")
        obj_class = g("ObjectClass")
        detail.update({"object_class": obj_class, "object_guid": g("ObjectGUID"), "ds_name": g("DSName"),
                       "attribute": g("AttributeLDAPDisplayName"), "value": (g("AttributeValue") or "")[:800],
                       "operation": {"%%14674": "value added", "%%14675": "value deleted"}.get(g("OperationType") or "", g("OperationType"))})
        if _lower(obj_class) == "grouppolicycontainer":
            detail["gpo"] = True
            action = {"object_modified": "gpo_modified", "object_created": "gpo_created", "object_deleted": "gpo_deleted"}.get(action, action)
            severity = "high"
            m2 = re.match(r"^cn=(\{[0-9a-f-]+\})", _lower(target_object or ""))
            if m2:
                detail["gpo_guid"] = m2.group(1)
        if _lower(obj_class) in ("user", "group", "computer") and _lower(detail.get("attribute")) in ("member", "useraccountcontrol", "sidhistory", "admincount", "serviceprincipalname", "msds-allowedtodelegateto"):
            severity = "high"
    elif eid == 4719:
        detail.update({"category_id": g("CategoryId"), "subcategory_id": g("SubcategoryId"), "subcategory_guid": g("SubcategoryGuid"),
                       "changes": g("AuditPolicyChanges")})
        ch = _lower(detail.get("changes"))
        detail["removed"] = "%%8449" in ch or "%%8451" in ch or "removed" in ch
        if detail["removed"]:
            severity = "critical"
    elif eid == 4713:
        detail["changes"] = g("KerberosPolicyChange")
    elif eid == 1102:
        severity = "critical"
    elif eid == 4738 or eid == 4742:
        changed = {}
        for k in ("SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "ScriptPath", "ProfilePath",
                  "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId", "AllowedToDelegateTo",
                  "UserAccountControl", "SidHistory", "LogonHours", "ServicePrincipalNames", "DnsHostName"):
            v = g(k)
            if v:
                changed[k] = v[:300]
        detail["changed"] = changed
        uac = _lower(changed.get("UserAccountControl"))
        if "2089" in uac or "2096" in uac:                     # %%2089 'Don't Expire Password' - Enabled, %%2096 'Don't Require Preauth'
            detail["uac_flags"] = uac
            severity = "high"
        if changed.get("AllowedToDelegateTo"):
            severity = "high"
    elif eid == 4720 or eid == 4741:
        detail["sam_account_name"] = g("SamAccountName")
        detail["upn"] = g("UserPrincipalName")
        detail["uac"] = g("UserAccountControl")
        if eid == 4741:
            detail["dns_host_name"] = g("DnsHostName")

    ev = {
        "category": "ad_event", "type": "identity", "source": "windows_security_log", "collector": "ad",
        "identity_category": cat, "event_id": eid, "action": action, "outcome": outcome, "severity": severity,
        "description": description, "timestamp": ts, "record_number": record_number,
        "computer": computer, "domain": domain or target_domain or subject_domain,
        "subject_user": subject_user, "subject_sid": subject_sid, "subject_domain": subject_domain,
        "target_user": target_user, "target_sid": target_sid, "target_domain": target_domain,
        "target_group": target_group, "target_object": target_object, "source_ip": source_ip,
        # flat aliases so the threat policy engine ("auth"-like fields) can match identity events
        "username": target_user or subject_user, "auth_source_ip": source_ip,
        "privileged": bool(privileged) if cat == "group" else None,
        "detail": detail,
    }
    return {k: v for k, v in ev.items() if v is not None}


def parse_event_data(eid: int, event_data: dict, ts: str, record_number: Optional[int] = None,
                     computer: Optional[str] = None, domain: Optional[str] = None) -> Optional[dict]:
    """XML shape: {"SubjectUserName": "...", ...} (the EventData of Get-WinEvent / EvtQuery)."""
    return build_event(eid, {k: ("" if v is None else str(v)) for k, v in (event_data or {}).items()}, ts, record_number, computer, domain)


def parse_strings(eid: int, strings: list, ts: str, record_number: Optional[int] = None,
                  computer: Optional[str] = None, domain: Optional[str] = None) -> Optional[dict]:
    """Classic shape: the positional StringInserts of win32evtlog.ReadEventLog."""
    return build_event(eid, strings_to_data(eid, strings), ts, record_number, computer, domain)


def parse_xml_event(xml_text: str, domain: Optional[str] = None) -> Optional[dict]:
    """An <Event> XML document (Get-WinEvent .ToXml()) → identity event. Namespace-agnostic."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    def find(el, name):
        for ch in el.iter():
            if ch.tag.split("}")[-1] == name:
                return ch
        return None
    sysel = find(root, "System")
    if sysel is None:
        return None
    eid_el, rec_el, time_el, comp_el = find(sysel, "EventID"), find(sysel, "EventRecordID"), find(sysel, "TimeCreated"), find(sysel, "Computer")
    try:
        eid = int((eid_el.text or "0").strip())
    except (AttributeError, ValueError):
        return None
    data = {}
    ed = find(root, "EventData")
    if ed is not None:
        for d in ed:
            if d.tag.split("}")[-1] == "Data":
                data[d.get("Name") or f"Data{len(data)}"] = (d.text or "").strip()
    ts = (time_el.get("SystemTime") if time_el is not None else None) or datetime.now(timezone.utc).isoformat()
    rec = int(rec_el.text) if rec_el is not None and (rec_el.text or "").strip().isdigit() else None
    return build_event(eid, data, ts, rec, comp_el.text if comp_el is not None else None, domain)


# ── snapshot ───────────────────────────────────────────────────────────────
def _run(cmd: list[str], timeout: float = 120.0) -> tuple[int, str]:
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0x4000)
        env = dict(os.environ, LC_ALL="C", LANG="C")
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, **kw)
        raw = (p.stdout or b"") + (b"\n" + p.stderr if p.returncode and p.stderr else b"")
        for enc in ("utf-8", "cp437", "latin-1"):
            try:
                return p.returncode, raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, raw.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, f"{type(e).__name__}: {e}"


def _ps(script: str, timeout: float = 900.0) -> tuple[int, str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc], timeout)


def _env_flag(name: str) -> Optional[bool]:
    v = os.environ.get(name, "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return None


def detect_role() -> dict:
    """{"role": dc | member_rsat | member_no_rsat | workgroup | not_windows, "events": bool, "snapshot": bool,
    "message": str}. AD_MONITOR=1 forces snapshot mode on, AD_MONITOR=0 turns everything off."""
    forced = _env_flag("AD_MONITOR")
    if sys.platform != "win32":
        return {"role": "not_windows", "events": False, "snapshot": False, "message": "AD monitoring runs on Windows only"}
    if forced is False:
        return {"role": "off", "events": False, "snapshot": False, "message": "AD_MONITOR=0 — AD monitoring turned off in the agent's .env"}
    rc, out = _ps("$cs = Get-WmiObject Win32_ComputerSystem; $m = Get-Module -ListAvailable ActiveDirectory | Select -First 1; "
                  "@{ role = [int]$cs.DomainRole; part = [bool]$cs.PartOfDomain; domain = $cs.Domain; rsat = [bool]$m } | ConvertTo-Json -Compress", timeout=90)
    try:
        info = json.loads(out[out.index("{"):]) if rc == 0 and "{" in out else {}
    except ValueError:
        info = {}
    role = int(info.get("role") or 0)
    rsat = bool(info.get("rsat"))
    domain = info.get("domain")
    if role in (4, 5):
        return {"role": "dc", "events": True, "snapshot": True, "domain": domain, "rsat": rsat,
                "message": f"domain controller of {domain} ({'primary' if role == 5 else 'backup'}): Security log + directory snapshot"}
    if info.get("part") or forced:
        if rsat:
            return {"role": "member_rsat", "events": False, "snapshot": True, "domain": domain, "rsat": True,
                    "message": f"domain member of {domain} with the RSAT ActiveDirectory module: directory snapshot only (events come from the DCs)"}
        if forced:
            return {"role": "member_no_rsat", "events": False, "snapshot": True, "domain": domain, "rsat": False,
                    "message": "AD_MONITOR=1 but the RSAT ActiveDirectory module is missing — using ADSI (System.DirectoryServices) for the snapshot; "
                               "install RSAT for replication, GPO and fine-grained policy facts: "
                               "Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0"}
        return {"role": "member_no_rsat", "events": False, "snapshot": False, "domain": domain, "rsat": False,
                "message": "domain member without the RSAT ActiveDirectory module — AD monitoring off. Either install the agent on a domain "
                           "controller, or install RSAT (Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0) "
                           "and set AD_MONITOR=1 in the agent's .env for remote directory queries"}
    return {"role": "workgroup", "events": False, "snapshot": False, "domain": None, "rsat": rsat,
            "message": "not joined to a domain — AD monitoring off"}


def is_domain_controller() -> bool:
    """True on a DC (DomainRole 4/5) or when AD_MONITOR=1 is set (kept for callers of the 9.1.1 preview)."""
    r = detect_role()
    return r["role"] == "dc" or (r.get("snapshot") and _env_flag("AD_MONITOR") is True)


# One JSON document, the same keys from both scripts. Users are capped in the script too (Select -First) so a
# 100 000-user forest never produces a 100 MB string; the counts come from a separate pass.
PS_AD_MODULE = r"""
$ErrorActionPreference = 'Continue'
$cap = %(cap)d
$r = @{ source = 'ActiveDirectory'; errors = @{} }
try { Import-Module ActiveDirectory -ErrorAction Stop } catch { $r.errors.module = "$_"; $r | ConvertTo-Json -Depth 6 -Compress; exit 0 }
$ft = { param($d) if ($d) { $d.ToUniversalTime().ToString('o') } else { $null } }
try {
  $d = Get-ADDomain; $f = Get-ADForest
  $r.domain = @{ name = $d.DNSRoot; netbios = $d.NetBIOSName; sid = $d.DomainSID.Value; dn = $d.DistinguishedName; forest = $f.Name
    domain_mode = "$($d.DomainMode)"; forest_mode = "$($f.ForestMode)"
    fsmo = @{ pdc = $d.PDCEmulator; rid = $d.RIDMaster; infrastructure = $d.InfrastructureMaster; schema = $f.SchemaMaster; naming = $f.DomainNamingMaster } }
} catch { $r.errors.domain = "$_" }
try { $r.dcs = @(Get-ADDomainController -Filter * | % { @{ name = $_.HostName; ip = $_.IPv4Address; site = $_.Site; os = $_.OperatingSystem
    gc = [bool]$_.IsGlobalCatalog; read_only = [bool]$_.IsReadOnly; roles = @($_.OperationMasterRoles | % { "$_" }) } }) } catch { $r.errors.dcs = "$_" }
try {
  $p = Get-ADDefaultDomainPasswordPolicy
  $r.password_policy = @{ min_length = $p.MinPasswordLength; max_age_days = [int]$p.MaxPasswordAge.TotalDays; min_age_days = [int]$p.MinPasswordAge.TotalDays
    history = $p.PasswordHistoryCount; complexity = [bool]$p.ComplexityEnabled; reversible = [bool]$p.ReversibleEncryptionEnabled
    lockout_threshold = $p.LockoutThreshold; lockout_duration_min = [int]$p.LockoutDuration.TotalMinutes; lockout_window_min = [int]$p.LockoutObservationWindow.TotalMinutes }
  $r.fine_grained_policies = @(Get-ADFineGrainedPasswordPolicy -Filter * | % { @{ name = $_.Name; precedence = $_.Precedence; min_length = $_.MinPasswordLength
    max_age_days = [int]$_.MaxPasswordAge.TotalDays; lockout_threshold = $_.LockoutThreshold; complexity = [bool]$_.ComplexityEnabled; applies_to = @($_.AppliesTo | % { "$_" }) } })
} catch { $r.errors.policy = "$_" }
try { $r.trusts = @(Get-ADTrust -Filter * | % { @{ name = $_.Name; direction = "$($_.Direction)"; type = "$($_.TrustType)"; transitive = [bool]$_.IntraForest
    forest_transitive = [bool]$_.ForestTransitive; sid_filtering = [bool]$_.SIDFilteringQuarantined; selective_auth = [bool]$_.SelectiveAuthentication } }) } catch { $r.errors.trusts = "$_" }
try {
  $k = Get-ADUser krbtgt -Properties PasswordLastSet
  $r.krbtgt = @{ password_last_set = (& $ft $k.PasswordLastSet) }
} catch { $r.errors.krbtgt = "$_" }
try {
  $acl = Get-Acl ("AD:\CN=AdminSDHolder,CN=System," + $d.DistinguishedName)
  $r.adminsdholder = @{ sddl = $acl.Sddl }
} catch { $r.errors.adminsdholder = "$_" }
try {
  $r.privileged_groups = @{}
  foreach ($gname in @('Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','DnsAdmins','Server Operators','Print Operators','Group Policy Creator Owners')) {
    try { $g = Get-ADGroup -Identity $gname -ErrorAction Stop
      $r.privileged_groups[$gname] = @(Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | % { @{ name = $_.SamAccountName; sid = $_.SID.Value; class = $_.objectClass } }) } catch { }
  }
} catch { $r.errors.groups = "$_" }
try {
  $props = 'Enabled','LastLogonDate','PasswordLastSet','PasswordNeverExpires','AllowReversiblePasswordEncryption','UseDESKeyOnly','DoesNotRequirePreAuth','ServicePrincipalName','AdminCount','LockedOut','PasswordNotRequired','msDS-SupportedEncryptionTypes','TrustedForDelegation','whenCreated','SID','SamAccountName','PasswordExpired'
  $all = Get-ADUser -Filter * -Properties $props
  $r.users_total = @($all).Count
  $r.users = @($all | Select-Object -First $cap | % { @{ name = $_.SamAccountName; sid = $_.SID.Value; enabled = [bool]$_.Enabled
    last_logon = (& $ft $_.LastLogonDate); pwd_last_set = (& $ft $_.PasswordLastSet); created = (& $ft $_.whenCreated)
    pwd_never_expires = [bool]$_.PasswordNeverExpires; reversible = [bool]$_.AllowReversiblePasswordEncryption; des_only = [bool]$_.UseDESKeyOnly
    no_preauth = [bool]$_.DoesNotRequirePreAuth; spn = @($_.ServicePrincipalName); admin_count = [int]$_.AdminCount; locked = [bool]$_.LockedOut
    pwd_not_required = [bool]$_.PasswordNotRequired; enc_types = $_.'msDS-SupportedEncryptionTypes'; delegation = [bool]$_.TrustedForDelegation; pwd_expired = [bool]$_.PasswordExpired } })
} catch { $r.errors.users = "$_" }
try {
  $allc = Get-ADComputer -Filter * -Properties OperatingSystem,OperatingSystemVersion,LastLogonDate,Enabled,PasswordLastSet,whenCreated,SID,TrustedForDelegation
  $r.computers_total = @($allc).Count
  $r.computers = @($allc | Select-Object -First $cap | % { @{ name = $_.Name; sid = $_.SID.Value; os = $_.OperatingSystem; os_version = $_.OperatingSystemVersion
    last_logon = (& $ft $_.LastLogonDate); pwd_last_set = (& $ft $_.PasswordLastSet); enabled = [bool]$_.Enabled; created = (& $ft $_.whenCreated); delegation = [bool]$_.TrustedForDelegation } })
} catch { $r.errors.computers = "$_" }
try { $r.groups_total = @(Get-ADGroup -Filter *).Count } catch { $r.errors.groups_total = "$_" }
try {
  $r.replication = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -Partition * -ErrorAction Stop | % { @{ partner = $_.Partner; partition = $_.Partition
    last_success = (& $ft $_.LastReplicationSuccess); last_attempt = (& $ft $_.LastReplicationAttempt); last_result = $_.LastReplicationResult; consecutive_failures = $_.ConsecutiveReplicationFailures } })
} catch {
  $r.errors.replication = "$_"
  try { $r.repadmin = (repadmin /showrepl /csv 2>&1 | Out-String) } catch { }
}
try { $r.dcdiag = (dcdiag /q 2>&1 | Out-String) } catch { $r.errors.dcdiag = "$_" }
try {
  $sv = Get-WmiObject -Namespace root\MicrosoftDFS -Class DfsrReplicatedFolderInfo -ErrorAction Stop | ? { $_.ReplicatedFolderName -eq 'SYSVOL Share' }
  if ($sv) { $r.sysvol = @{ engine = 'DFSR'; state = [int]$sv.State; state_text = @('Uninitialized','Initialized','Initial Sync','Auto Recovery','Normal','In Error')[[int]$sv.State] } }
  else { $r.sysvol = @{ engine = 'FRS or unknown'; state = $null } }
} catch { $r.errors.sysvol = "$_"; $r.sysvol = @{ engine = 'unknown'; state = $null } }
try { $sc = Get-DnsServerScavenging -ErrorAction Stop; $r.dns_scavenging = @{ enabled = [bool]$sc.ScavengingState; interval_hours = [int]$sc.ScavengingInterval.TotalHours; last_run = (& $ft $sc.LastScavengeTime) } } catch { $r.errors.dns_scavenging = "$_" }
try { $r.gpos = @(Get-GPO -All -ErrorAction Stop | % { @{ name = $_.DisplayName; id = "$($_.Id)"; modified = (& $ft $_.ModificationTime); created = (& $ft $_.CreationTime)
    computer_version = $_.Computer.DSVersion; user_version = $_.User.DSVersion; status = "$($_.GpoStatus)"; linked = $null } }) } catch { $r.errors.gpos = "$_" }
$r.taken_at = (Get-Date).ToUniversalTime().ToString('o')
$r | ConvertTo-Json -Depth 6 -Compress
"""

# ADSI fallback (member server without RSAT, or the module failed): System.DirectoryServices only.
PS_ADSI = r"""
$ErrorActionPreference = 'Continue'
$cap = %(cap)d
$r = @{ source = 'ADSI'; errors = @{} }
$ft = { param($v) if ($v -and $v -gt 0) { [DateTime]::FromFileTimeUtc([int64]$v).ToString('o') } else { $null } }
$gt = { param($d) if ($d) { ([DateTime]$d).ToUniversalTime().ToString('o') } else { $null } }
try {
  $root = [ADSI]'LDAP://RootDSE'
  $dn = $root.defaultNamingContext.ToString(); $cfg = $root.configurationNamingContext.ToString()
  $dom = [ADSI]"LDAP://$dn"
  $sidb = $dom.objectSid.Value; $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidb, 0)).Value
  $r.domain = @{ name = ($dn -replace 'DC=','' -replace ',','.'); dn = $dn; sid = $sid; fsmo = @{ pdc = "$($dom.fSMORoleOwner)" } }
  $r.password_policy = @{ min_length = [int]"$($dom.minPwdLength)"; history = [int]"$($dom.pwdHistoryLength)"; lockout_threshold = [int]"$($dom.lockoutThreshold)"
    max_age_days = [int](-([int64]"$($dom.ConvertLargeIntegerToInt64($dom.maxPwdAge.Value))") / 864000000000)
    lockout_duration_min = [int](-([int64]"$($dom.ConvertLargeIntegerToInt64($dom.lockoutDuration.Value))") / 600000000)
    complexity = (([int]"$($dom.pwdProperties)") -band 1) -eq 1; reversible = (([int]"$($dom.pwdProperties)") -band 16) -eq 16 }
} catch { $r.errors.domain = "$_" }
function Search($filter, $props, $base, $max) {
  $s = New-Object System.DirectoryServices.DirectorySearcher
  if ($base) { $s.SearchRoot = [ADSI]"LDAP://$base" }
  $s.Filter = $filter; $s.PageSize = 1000; if ($max) { $s.SizeLimit = $max }
  foreach ($p in $props) { [void]$s.PropertiesToLoad.Add($p) }
  return $s.FindAll()
}
function P($e, $n) { if ($e.Properties[$n].Count -gt 0) { $e.Properties[$n][0] } else { $null } }
function Sid($e) { $b = P $e 'objectsid'; if ($b) { (New-Object System.Security.Principal.SecurityIdentifier($b, 0)).Value } else { $null } }
try {
  $dcs = Search '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' @('dnshostname','operatingsystem','objectsid') $dn 0
  $r.dcs = @($dcs | % { @{ name = (P $_ 'dnshostname'); os = (P $_ 'operatingsystem'); roles = @() } })
} catch { $r.errors.dcs = "$_" }
try {
  $r.trusts = @(Search '(objectClass=trustedDomain)' @('name','trustdirection','trusttype','trustattributes') $dn 0 | % { @{ name = (P $_ 'name'); direction = "$(P $_ 'trustdirection')"; type = "$(P $_ 'trusttype')"; attributes = "$(P $_ 'trustattributes')" } })
} catch { $r.errors.trusts = "$_" }
try { $k = Search '(sAMAccountName=krbtgt)' @('pwdlastset') $dn 1; $r.krbtgt = @{ password_last_set = (& $ft (P ($k[0]) 'pwdlastset')) } } catch { $r.errors.krbtgt = "$_" }
try { $acl = (Get-Acl "AD:\CN=AdminSDHolder,CN=System,$dn" -ErrorAction Stop); $r.adminsdholder = @{ sddl = $acl.Sddl } } catch {
  try { $h = [ADSI]"LDAP://CN=AdminSDHolder,CN=System,$dn"; $r.adminsdholder = @{ sddl = $h.ObjectSecurity.GetSecurityDescriptorSddlForm('All') } } catch { $r.errors.adminsdholder = "$_" } }
try {
  $r.privileged_groups = @{}
  foreach ($gname in @('Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','DnsAdmins','Server Operators','Print Operators','Group Policy Creator Owners')) {
    $g = Search "(&(objectClass=group)(sAMAccountName=$gname))" @('distinguishedname') $dn 1
    if ($g.Count -gt 0) { $gdn = P ($g[0]) 'distinguishedname'
      $m = Search "(&(|(objectClass=user)(objectClass=group))(memberOf:1.2.840.113556.1.4.1941:=$gdn))" @('samaccountname','objectsid','objectclass') $dn 0
      $r.privileged_groups[$gname] = @($m | % { @{ name = (P $_ 'samaccountname'); sid = (Sid $_); class = "$($_.Properties['objectclass'][-1])" } }) }
  }
} catch { $r.errors.groups = "$_" }
try {
  $u = Search '(&(objectCategory=person)(objectClass=user))' @('samaccountname','objectsid','useraccountcontrol','lastlogontimestamp','pwdlastset','serviceprincipalname','admincount','lockouttime','msds-supportedencryptiontypes','whencreated') $dn 0
  $r.users_total = $u.Count; $n = 0
  $r.users = @(foreach ($e in $u) { if ($n -ge $cap) { break }; $n++; $uac = [int](P $e 'useraccountcontrol'); $lt = P $e 'lockouttime'
    @{ name = (P $e 'samaccountname'); sid = (Sid $e); enabled = (($uac -band 2) -eq 0); last_logon = (& $ft (P $e 'lastlogontimestamp')); pwd_last_set = (& $ft (P $e 'pwdlastset'))
      created = (& $gt (P $e 'whencreated')); pwd_never_expires = (($uac -band 65536) -ne 0); reversible = (($uac -band 128) -ne 0); des_only = (($uac -band 2097152) -ne 0)
      no_preauth = (($uac -band 4194304) -ne 0); spn = @($e.Properties['serviceprincipalname']); admin_count = [int](P $e 'admincount'); locked = ($lt -and $lt -gt 0)
      pwd_not_required = (($uac -band 32) -ne 0); enc_types = (P $e 'msds-supportedencryptiontypes'); delegation = (($uac -band 524288) -ne 0) } })
} catch { $r.errors.users = "$_" }
try {
  $c = Search '(objectCategory=computer)' @('name','objectsid','operatingsystem','operatingsystemversion','lastlogontimestamp','pwdlastset','useraccountcontrol','whencreated') $dn 0
  $r.computers_total = $c.Count; $n = 0
  $r.computers = @(foreach ($e in $c) { if ($n -ge $cap) { break }; $n++; $uac = [int](P $e 'useraccountcontrol')
    @{ name = (P $e 'name'); sid = (Sid $e); os = (P $e 'operatingsystem'); os_version = (P $e 'operatingsystemversion'); last_logon = (& $ft (P $e 'lastlogontimestamp'))
      pwd_last_set = (& $ft (P $e 'pwdlastset')); enabled = (($uac -band 2) -eq 0); created = (& $gt (P $e 'whencreated')); delegation = (($uac -band 524288) -ne 0) } })
} catch { $r.errors.computers = "$_" }
try { $r.groups_total = (Search '(objectClass=group)' @('name') $dn 0).Count } catch { }
try {
  $g = Search '(objectClass=groupPolicyContainer)' @('displayname','name','whenchanged','whencreated','versionnumber','flags') $dn 0
  $r.gpos = @($g | % { $v = [int](P $_ 'versionnumber'); @{ name = (P $_ 'displayname'); id = (P $_ 'name'); modified = (& $gt (P $_ 'whenchanged')); created = (& $gt (P $_ 'whencreated'))
    computer_version = ($v -band 65535); user_version = ($v -shr 16); status = "$(P $_ 'flags')" } })
} catch { $r.errors.gpos = "$_" }
try { $r.repadmin = (repadmin /showrepl /csv 2>&1 | Out-String) } catch { $r.errors.replication = "$_" }
try { $r.dcdiag = (dcdiag /q 2>&1 | Out-String) } catch { $r.errors.dcdiag = "$_" }
$r.taken_at = (Get-Date).ToUniversalTime().ToString('o')
$r | ConvertTo-Json -Depth 6 -Compress
"""


def _dt(v) -> Optional[datetime]:
    if not v:
        return None
    try:
        s = str(v)
        if re.match(r"^/Date\((\d+)\)/$", s):                  # ConvertTo-Json on old PowerShell
            return datetime.fromtimestamp(int(re.match(r"^/Date\((\d+)\)/$", s).group(1)) / 1000, tz=timezone.utc)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _days(v, now: datetime) -> Optional[int]:
    dt = _dt(v)
    return int((now - dt).total_seconds() // 86400) if dt else None


def _list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        return [v]
    return [v]


def parse_repadmin_csv(text: str) -> list[dict]:
    """`repadmin /showrepl /csv` → partner rows (last success / failure, consecutive failures)."""
    import csv
    import io
    rows = []
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return rows
    try:
        rd = csv.DictReader(io.StringIO("\n".join(lines)))
        for r in rd:
            if not r:
                continue
            rows.append({"partner": r.get("Source DSA") or r.get("Source DC"), "partition": r.get("Naming Context"),
                         "last_success": r.get("Last Success Time"), "last_failure": r.get("Last Failure Time"),
                         "consecutive_failures": int(r.get("Number of Failures") or 0),
                         "last_result": int(r.get("Last Failure Status") or 0), "transport": r.get("Transport Type")})
    except Exception:                                           # noqa: BLE001
        return rows
    return rows


def parse_dcdiag(text: str) -> dict:
    """`dcdiag /q` prints only failures: {"failed_tests": [...], "lines": n, "ok": bool}."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    failed = []
    for ln in lines:
        m = re.search(r"failed test (\w+)", ln, re.I)
        if m:
            failed.append(m.group(1))
    failed = sorted(set(failed))
    return {"ok": not lines, "failed_tests": failed, "lines": lines[:60]}


def _enc_names(v) -> Optional[list[str]]:
    try:
        n = int(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None
    if n is None:
        return None
    names = []
    for bit, name in ((1, "DES-CRC"), (2, "DES-MD5"), (4, "RC4"), (8, "AES128"), (16, "AES256")):
        if n & bit:
            names.append(name)
    return names


def build_snapshot(raw: dict, now: Optional[datetime] = None, stale_days: int = STALE_DAYS) -> dict:
    """The JSON of either script → {"summary", "objects", "domain", "errors", ...} ready for the server.

    objects: [{kind, name, sid, guid, attributes, findings[]}] for users (findings only, to stay bounded —
    plus every privileged account), computers with findings, privileged groups, GPOs, trusts, DCs."""
    now = now or datetime.now(timezone.utc)
    raw = raw or {}
    errors = dict(raw.get("errors") or {})
    dom = raw.get("domain") or {}
    domain = dom.get("name") or None
    objects: list[dict] = []
    summary: dict = {"schema": SCHEMA, "source": raw.get("source"), "domain": domain, "netbios": dom.get("netbios"),
                     "forest": dom.get("forest"), "domain_mode": dom.get("domain_mode"), "forest_mode": dom.get("forest_mode"),
                     "fsmo": dom.get("fsmo") or {}, "taken_at": raw.get("taken_at")}

    # privileged membership (name → groups)
    priv_groups = raw.get("privileged_groups") or {}
    priv_of: dict[str, list[str]] = {}
    for gname, members in priv_groups.items():
        for m in _list(members):
            n = _lower((m or {}).get("name"))
            if n:
                priv_of.setdefault(n, []).append(gname)
        objects.append({"kind": "group", "name": gname, "sid": None, "guid": None,
                        "attributes": {"members": [{"name": (m or {}).get("name"), "sid": (m or {}).get("sid"), "class": (m or {}).get("class")} for m in _list(members)][:500],
                                       "member_count": len(_list(members)), "privileged": True},
                        "findings": (["empty_privileged_group"] if gname in ("Domain Admins",) and not _list(members) else [])})
    summary["privileged_groups"] = {g: len(_list(m)) for g, m in priv_groups.items()}
    summary["privileged_accounts"] = len(priv_of)

    # users
    users = _list(raw.get("users"))[:MAX_USERS]
    counts = {"total": raw.get("users_total") if raw.get("users_total") is not None else len(users), "listed": len(users),
              "enabled": 0, "disabled": 0, "stale": 0, "pwd_never_expires": 0, "reversible": 0, "des_only": 0, "rc4_only": 0,
              "no_preauth": 0, "spn": 0, "admin_count": 0, "locked": 0, "pwd_not_required": 0, "delegation": 0,
              "privileged": 0, "privileged_stale": 0, "pwd_older_than_year": 0}
    for u in users:
        if not isinstance(u, dict):
            continue
        name = u.get("name") or ""
        findings = []
        enabled = bool(u.get("enabled"))
        counts["enabled" if enabled else "disabled"] += 1
        last_days = _days(u.get("last_logon"), now)
        created_days = _days(u.get("created"), now)
        pwd_days = _days(u.get("pwd_last_set"), now)
        stale = enabled and ((last_days is not None and last_days > stale_days) or (last_days is None and (created_days or 0) > stale_days))
        is_priv = (_lower(name) in priv_of or int(u.get("admin_count") or 0) == 1) and _lower(name) != "krbtgt"
        if stale:
            counts["stale"] += 1; findings.append("stale")
        if u.get("pwd_never_expires") and enabled:
            counts["pwd_never_expires"] += 1; findings.append("pwd_never_expires")
        if u.get("reversible"):
            counts["reversible"] += 1; findings.append("reversible_encryption")
        if u.get("des_only"):
            counts["des_only"] += 1; findings.append("des_only")
        enc = _enc_names(u.get("enc_types"))
        if enc is not None and enc and not any(e.startswith("AES") for e in enc):
            counts["rc4_only"] += 1; findings.append("rc4_only")
        if u.get("no_preauth") and enabled:
            counts["no_preauth"] += 1; findings.append("asrep_roastable")
        spn = [s for s in _list(u.get("spn")) if s]
        if spn and _lower(name) != "krbtgt" and enabled:
            counts["spn"] += 1; findings.append("kerberoastable")
        if int(u.get("admin_count") or 0) == 1:
            counts["admin_count"] += 1
        if u.get("locked"):
            counts["locked"] += 1; findings.append("locked")
        if u.get("pwd_not_required") and enabled:
            counts["pwd_not_required"] += 1; findings.append("pwd_not_required")
        if u.get("delegation"):
            counts["delegation"] += 1; findings.append("unconstrained_delegation")
        if pwd_days is not None and pwd_days > 365 and enabled:
            counts["pwd_older_than_year"] += 1; findings.append("pwd_older_than_year")
        if is_priv:
            counts["privileged"] += 1; findings.append("privileged")
            if stale:
                counts["privileged_stale"] += 1; findings.append("privileged_stale")
        if findings:
            objects.append({"kind": "user", "name": name, "sid": u.get("sid"), "guid": None,
                            "attributes": {"enabled": enabled, "last_logon": u.get("last_logon"), "last_logon_days": last_days,
                                           "pwd_last_set": u.get("pwd_last_set"), "pwd_age_days": pwd_days, "created": u.get("created"),
                                           "spn": spn[:20], "admin_count": int(u.get("admin_count") or 0), "enc_types": enc,
                                           "privileged_groups": priv_of.get(_lower(name), []), "pwd_expired": u.get("pwd_expired")},
                            "findings": findings})
    summary["users"] = counts
    if counts["listed"] < (counts["total"] or 0):
        summary["users"]["capped"] = True

    # computers
    comps = _list(raw.get("computers"))[:MAX_COMPUTERS]
    cc = {"total": raw.get("computers_total") if raw.get("computers_total") is not None else len(comps), "listed": len(comps),
          "enabled": 0, "stale": 0, "delegation": 0, "by_os": {}, "old_os": 0}
    for c in comps:
        if not isinstance(c, dict):
            continue
        findings = []
        enabled = bool(c.get("enabled"))
        cc["enabled"] += 1 if enabled else 0
        osname = (c.get("os") or "unknown").strip()
        cc["by_os"][osname] = cc["by_os"].get(osname, 0) + 1
        last_days = _days(c.get("last_logon"), now)
        if enabled and ((last_days is not None and last_days > stale_days) or (last_days is None and (_days(c.get("created"), now) or 0) > stale_days)):
            cc["stale"] += 1; findings.append("stale")
        if c.get("delegation"):
            cc["delegation"] += 1; findings.append("unconstrained_delegation")
        if re.search(r"windows (server )?(2003|2008|2012|xp|7|8|vista)\b", osname.lower()) and enabled:
            cc["old_os"] += 1; findings.append("unsupported_os")
        if findings:
            objects.append({"kind": "computer", "name": c.get("name"), "sid": c.get("sid"), "guid": None,
                            "attributes": {"os": osname, "os_version": c.get("os_version"), "last_logon": c.get("last_logon"),
                                           "last_logon_days": last_days, "enabled": enabled, "pwd_last_set": c.get("pwd_last_set")},
                            "findings": findings})
    cc["by_os"] = dict(sorted(cc["by_os"].items(), key=lambda kv: -kv[1])[:25])
    summary["computers"] = cc
    summary["groups_total"] = raw.get("groups_total")

    # DCs, FSMO, trusts, GPOs
    dcs = [d for d in _list(raw.get("dcs")) if isinstance(d, dict)]
    summary["dcs"] = {"count": len(dcs), "names": [d.get("name") for d in dcs][:50], "read_only": sum(1 for d in dcs if d.get("read_only")),
                      "global_catalogs": sum(1 for d in dcs if d.get("gc"))}
    for d in dcs:
        objects.append({"kind": "dc", "name": d.get("name"), "sid": None, "guid": None,
                        "attributes": {"ip": d.get("ip"), "site": d.get("site"), "os": d.get("os"), "gc": d.get("gc"),
                                       "read_only": d.get("read_only"), "roles": _list(d.get("roles"))}, "findings": []})
    trusts = [t for t in _list(raw.get("trusts")) if isinstance(t, dict)]
    summary["trusts"] = {"count": len(trusts), "without_sid_filtering": sum(1 for t in trusts if t.get("sid_filtering") is False)}
    for t in trusts:
        f = []
        if t.get("sid_filtering") is False:
            f.append("sid_filtering_off")
        objects.append({"kind": "trust", "name": t.get("name"), "sid": None, "guid": None, "attributes": t, "findings": f})
    gpos = [g for g in _list(raw.get("gpos")) if isinstance(g, dict)]
    def _recent(g):
        d = _days(g.get("modified"), now)
        return d is not None and d <= 7
    summary["gpos"] = {"count": len(gpos), "modified_7d": sum(1 for g in gpos if _recent(g))}
    for g in gpos:
        objects.append({"kind": "gpo", "name": g.get("name"), "sid": None, "guid": g.get("id"),
                        "attributes": {"modified": g.get("modified"), "created": g.get("created"), "computer_version": g.get("computer_version"),
                                       "user_version": g.get("user_version"), "status": g.get("status")},
                        "findings": (["modified_recently"] if _recent(g) else [])})

    # policy
    pp = raw.get("password_policy") or {}
    pol_findings = []
    if pp:
        if (pp.get("min_length") or 0) < 14:
            pol_findings.append("min_length_below_14")
        if pp.get("complexity") is False:
            pol_findings.append("complexity_off")
        if (pp.get("lockout_threshold") or 0) == 0:
            pol_findings.append("no_lockout")
        if (pp.get("max_age_days") or 0) in (0,) or (pp.get("max_age_days") or 0) > 365:
            pol_findings.append("max_age_over_365_or_never")
        if pp.get("reversible"):
            pol_findings.append("reversible_encryption")
        if (pp.get("history") or 0) < 12:
            pol_findings.append("history_below_12")
    summary["password_policy"] = {**pp, "findings": pol_findings}
    summary["fine_grained_policies"] = [p for p in _list(raw.get("fine_grained_policies")) if isinstance(p, dict)][:50]

    # krbtgt, AdminSDHolder, SYSVOL, DNS
    kp = (raw.get("krbtgt") or {}).get("password_last_set")
    summary["krbtgt"] = {"password_last_set": kp, "age_days": _days(kp, now)}
    sddl = (raw.get("adminsdholder") or {}).get("sddl")
    summary["adminsdholder"] = {"acl_hash": hashlib.sha256(sddl.encode()).hexdigest()[:32] if sddl else None, "aces": sddl.count("(") if sddl else None}
    summary["sysvol"] = raw.get("sysvol") or {}
    summary["dns_scavenging"] = raw.get("dns_scavenging") or None

    # replication + dcdiag
    rep = [x for x in _list(raw.get("replication")) if isinstance(x, dict)]
    if not rep and raw.get("repadmin"):
        rep = parse_repadmin_csv(raw.get("repadmin"))
    failing = [x for x in rep if int(x.get("consecutive_failures") or 0) > 0 or (x.get("last_result") not in (None, 0, "0"))]
    last_ok = [_dt(x.get("last_success")) for x in rep if _dt(x.get("last_success"))]
    summary["replication"] = {"partners": len(rep), "failing": len(failing),
                              "max_consecutive_failures": max([int(x.get("consecutive_failures") or 0) for x in rep] or [0]),
                              "oldest_success_hours": (round((now - min(last_ok)).total_seconds() / 3600, 1) if last_ok else None),
                              "partners_detail": [{"partner": x.get("partner"), "partition": x.get("partition"), "last_success": x.get("last_success"),
                                                   "last_result": x.get("last_result"), "consecutive_failures": int(x.get("consecutive_failures") or 0)} for x in rep][:60]}
    summary["dcdiag"] = parse_dcdiag(raw.get("dcdiag") or "") if raw.get("dcdiag") is not None else None

    # a compact finding count for tiles
    fc: dict[str, int] = {}
    for o in objects:
        for f in o.get("findings") or []:
            fc[f] = fc.get(f, 0) + 1
    summary["findings"] = fc
    summary["errors"] = errors
    return {"schema": SCHEMA, "domain": domain, "taken_at": raw.get("taken_at") or now.isoformat(), "summary": summary,
            "objects": objects, "errors": errors}


def collect_snapshot(cap: int = MAX_USERS) -> dict:
    """Run the AD-module script, fall back to ADSI, and build the snapshot. Never raises."""
    t0 = time.monotonic()
    raw: dict = {}
    errors: dict = {}
    for name, script in (("ActiveDirectory", PS_AD_MODULE), ("ADSI", PS_ADSI)):
        rc, out = _ps(script % {"cap": cap})
        text = out.strip()
        i = text.find("{")
        try:
            raw = json.loads(text[i:]) if i >= 0 else {}
        except ValueError:
            raw = {}
        if rc == 0 and raw and not (raw.get("errors") or {}).get("module") and (raw.get("users") is not None or raw.get("domain")):
            break
        errors[name] = (raw.get("errors") or {}).get("module") or f"exit {rc}: {text[:300]}"
        raw = {}
    snap = build_snapshot(raw)
    snap["errors"] = {**errors, **(snap.get("errors") or {})}
    snap["duration_ms"] = int((time.monotonic() - t0) * 1000)
    try:
        from version import AGENT_VERSION
        snap["agent_version"] = AGENT_VERSION
    except Exception:                                           # noqa: BLE001
        pass
    return snap


# ── collector ──────────────────────────────────────────────────────────────
class AdCollector:
    """Security-log events (every POLL_SECONDS) + directory snapshot (every 6 h)."""

    def __init__(self, dispatch: Callable, machine_info: dict, poll_interval: float = POLL_SECONDS,
                 snapshot_interval: float = SNAPSHOT_INTERVAL, start_delay: float = SNAPSHOT_START_DELAY,
                 role: Optional[dict] = None):
        self.role = role or {"role": "dc", "events": True, "snapshot": True, "message": "forced"}
        self._dispatch = dispatch
        self._mi = machine_info
        self._poll = float(poll_interval)
        self._interval = max(900.0, float(snapshot_interval))
        self._delay = float(start_delay)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._last_record = 0
        self._seen: set[int] = set()
        self.last_snapshot: Optional[dict] = None
        self.domain: Optional[str] = (os.environ.get("USERDNSDOMAIN") or "").lower() or None
        self.computer = (machine_info or {}).get("host_name") or platform.node()
        self.stats = {"events": 0, "polls": 0, "errors": 0, "snapshots": 0}

    # -- events --
    @staticmethod
    def _newest_record(evt, hand) -> int:
        return evt.GetOldestEventLogRecord(hand) + evt.GetNumberOfEventLogRecords(hand) - 1

    def poll_once(self, evt, log_type: str = "Security") -> int:
        hand = evt.OpenEventLog(None, log_type)
        try:
            newest = self._newest_record(evt, hand)
            if newest < self._last_record:
                self._last_record = 0
                self._seen.clear()
            if newest <= self._last_record:
                return 0
            flags = evt.EVENTLOG_BACKWARDS_READ | evt.EVENTLOG_SEQUENTIAL_READ
            fresh = []
            done = False
            while not done and not self._stop.is_set():
                chunk = evt.ReadEventLog(hand, flags, 0)
                if not chunk:
                    break
                for ev in chunk:
                    if ev.RecordNumber <= self._last_record or len(fresh) >= MAX_RECORDS_PER_POLL:
                        done = True
                        break
                    fresh.append(ev)
        finally:
            try:
                evt.CloseEventLog(hand)
            except Exception:                                   # noqa: BLE001
                pass
        self._last_record = max([self._last_record, newest] + [ev.RecordNumber for ev in fresh[:1]])
        n = 0
        for ev in reversed(fresh):
            eid = ev.EventID & 0xFFFF
            if eid not in INTERESTING_IDS or ev.RecordNumber in self._seen:
                continue
            self._seen.add(ev.RecordNumber)
            if len(self._seen) > 50_000:
                self._seen = set(sorted(self._seen)[-20_000:])
            try:
                ts = ev.TimeGenerated.isoformat() if hasattr(ev.TimeGenerated, "isoformat") else str(ev.TimeGenerated)
                out = parse_strings(eid, list(ev.StringInserts or []), ts, ev.RecordNumber,
                                    getattr(ev, "ComputerName", None) or self.computer, self.domain)
                if out:
                    self._dispatch(out, self._mi)
                    n += 1
            except Exception as e:                              # noqa: BLE001
                self.stats["errors"] += 1
                print(f"[ad] event {eid} parse error: {e}")
        self.stats["events"] += n
        self.stats["polls"] += 1
        return len(fresh)

    def _events_loop(self):
        try:
            import win32evtlog
        except ImportError:
            print("[ad] pywin32 not installed — AD event monitoring off")
            return
        try:
            hand = win32evtlog.OpenEventLog(None, "Security")
            try:
                self._last_record = self._newest_record(win32evtlog, hand)
            finally:
                win32evtlog.CloseEventLog(hand)
        except Exception as ex:                                 # noqa: BLE001
            print(f"[ad] Security log not readable: {ex}")
        warned = False
        while not self._stop.is_set():
            try:
                self.poll_once(win32evtlog)
                warned = False
            except Exception as ex:                             # noqa: BLE001
                if not warned:
                    print(f"[ad] Security log read: {ex}")
                    warned = True
            try:
                from utils import agent_perf
                wait = agent_perf.knob("AUTH_POLL_SECONDS", self._poll)
            except Exception:                                   # noqa: BLE001
                wait = self._poll
            self._stop.wait(wait)

    # -- snapshot --
    def _snapshot_loop(self):
        if self._stop.wait(self._delay):
            return
        while not self._stop.is_set():
            self.report()
            self._stop.wait(self._interval)

    def report(self) -> dict:
        """Collect the directory snapshot now and send one `ad_snapshot` event; returns it."""
        with self._lock:
            snap = collect_snapshot()
            self.last_snapshot = snap
            if snap.get("domain") and not self.domain:
                self.domain = snap["domain"]
            snap["role"] = self.role.get("role")
            snap["collected_on"] = self.computer
            ev = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  "category": "ad_inventory", "action": "ad_inventory", "outcome": "success", "severity": "info",
                  "collector": "ad", "snapshot": snap}
            try:
                self._dispatch(ev, self._mi)
                self.stats["snapshots"] += 1
            except Exception as e:                              # noqa: BLE001
                print(f"[ad] dispatch failed: {e}")
            s = snap.get("summary") or {}
            print(f"[ad] snapshot sent: domain {snap.get('domain')}, {((s.get('users') or {}).get('total'))} users, "
                  f"{len(snap.get('objects') or [])} objects with findings ({snap.get('duration_ms')} ms)")
            return snap

    def start(self):
        if any(t.is_alive() for t in self._threads):
            return
        self._stop = threading.Event()
        self._threads = []
        if self.role.get("events"):
            self._threads.append(threading.Thread(target=self._events_loop, daemon=True, name="ad-events"))
        if self.role.get("snapshot"):
            self._threads.append(threading.Thread(target=self._snapshot_loop, daemon=True, name="ad-snapshot"))
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()


_INSTANCE: Optional[AdCollector] = None
_ROLE: Optional[dict] = None


def create(dispatch: Callable, machine_info: dict) -> Optional[AdCollector]:
    """An AdCollector on domain controllers (events + snapshot) and on domain members with RSAT or
    AD_MONITOR=1 (snapshot only); None elsewhere — with the reason printed once."""
    global _INSTANCE, _ROLE
    if platform.system() != "Windows":
        return None
    _ROLE = detect_role()
    print(f"[ad] {_ROLE['message']}")
    if not (_ROLE.get("events") or _ROLE.get("snapshot")):
        return None
    _INSTANCE = AdCollector(dispatch, machine_info, role=_ROLE)
    return _INSTANCE


def snapshot_now(args: Optional[dict] = None) -> dict:
    """`ad_snapshot` command: collect and send the directory snapshot immediately."""
    if _INSTANCE is None:
        msg = (_ROLE or {}).get("message") or "AD monitoring is not running on this agent (not a domain controller; set AD_MONITOR=1 to force it)"
        return {"success": False, "error": msg, "role": (_ROLE or {}).get("role")}
    snap = _INSTANCE.report()
    s = snap.get("summary") or {}
    return {"success": True, "domain": snap.get("domain"), "taken_at": snap.get("taken_at"), "users": (s.get("users") or {}).get("total"),
            "objects": len(snap.get("objects") or []), "errors": snap.get("errors") or {}, "duration_ms": snap.get("duration_ms"),
            "role": _INSTANCE.role.get("role")}


# ── account actions (console → agent) ──────────────────────────────────────
_SAM = re.compile(r"^[A-Za-z0-9._$\-]{1,64}$")
PS_ACTION = {
    "disable": "Disable-ADAccount -Identity $u -Confirm:$false -ErrorAction Stop",
    "enable": "Enable-ADAccount -Identity $u -Confirm:$false -ErrorAction Stop",
    "unlock": "Unlock-ADAccount -Identity $u -Confirm:$false -ErrorAction Stop",
    "reset_password": ("$p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:GLX_NEWPW)) | ConvertTo-SecureString -AsPlainText -Force; "
                       "Set-ADAccountPassword -Identity $u -Reset -NewPassword $p -Confirm:$false -ErrorAction Stop; "
                       "if ($env:GLX_MUSTCHANGE -eq '1') { Set-ADUser -Identity $u -ChangePasswordAtLogon $true -ErrorAction Stop }"),
}


def account_action(action: str, args: Optional[dict] = None, runner: Optional[Callable] = None) -> dict:
    """Run one account action with the ActiveDirectory module (Disable-ADAccount / Enable-ADAccount /
    Unlock-ADAccount / Set-ADAccountPassword -Reset). The new password travels to PowerShell through an
    environment variable (base64), never on a command line or in a log. Returns {success, user, action, ...}."""
    args = args or {}
    user = str(args.get("user") or args.get("username") or "").strip()
    if action not in PS_ACTION:
        return {"success": False, "error": f"unknown AD action {action!r}"}
    if not user or not _SAM.match(user):
        return {"success": False, "error": "user must be a sAMAccountName (letters, digits, . _ - $)"}
    if sys.platform != "win32" and runner is None:
        return {"success": False, "error": "AD account actions run on a Windows agent only"}
    env_extra = {}
    if action == "reset_password":
        pw = args.get("new_password")
        if not pw or len(str(pw)) < 12:
            return {"success": False, "error": "new_password of at least 12 characters is required"}
        env_extra["GLX_NEWPW"] = base64.b64encode(str(pw).encode("utf-8")).decode()
        env_extra["GLX_MUSTCHANGE"] = "1" if args.get("must_change", True) else "0"
    script = ("$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; "
              "$u = $env:GLX_USER; $a = Get-ADUser -Identity $u -Properties Enabled,LockedOut,PasswordLastSet -ErrorAction Stop; "
              f"{PS_ACTION[action]}; "
              "$b = Get-ADUser -Identity $u -Properties Enabled,LockedOut,PasswordLastSet; "
              "@{ ok = $true; user = $b.SamAccountName; dn = $b.DistinguishedName; enabled = [bool]$b.Enabled; locked = [bool]$b.LockedOut; "
              "pwd_last_set = $(if ($b.PasswordLastSet) { $b.PasswordLastSet.ToUniversalTime().ToString('o') } else { $null }); "
              "was_enabled = [bool]$a.Enabled } | ConvertTo-Json -Compress")
    env = dict(os.environ, GLX_USER=user, **env_extra)
    run = runner or (lambda sc, en: _ps_env(sc, en))
    rc, out = run(script, env)
    text = (out or "").strip()
    i = text.find("{")
    try:
        res = json.loads(text[i:]) if i >= 0 else {}
    except ValueError:
        res = {}
    if rc != 0 or not res.get("ok"):
        err = text if "{" not in text else text[:i].strip() or "PowerShell failed"
        err = re.sub(r"(?i)password[^\n]*", "password ***", err)[:400]
        return {"success": False, "action": action, "user": user, "error": err or f"exit {rc}"}
    res.pop("ok", None)
    return {"success": True, "action": action, **res,
            "must_change": bool(args.get("must_change", True)) if action == "reset_password" else None}


def _ps_env(script: str, env: dict, timeout: float = 120.0) -> tuple[int, str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc]
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, **kw)
        raw = (p.stdout or b"") + (b"\n" + p.stderr if p.returncode and p.stderr else b"")
        return p.returncode, raw.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, f"{type(e).__name__}: {e}"


def status() -> dict:
    if _INSTANCE is None:
        return {"running": False, "role": (_ROLE or {}).get("role"), "message": (_ROLE or {}).get("message")}
    return {"running": True, "role": _INSTANCE.role.get("role"), "domain": _INSTANCE.domain, "stats": dict(_INSTANCE.stats),
            "last_snapshot_at": (_INSTANCE.last_snapshot or {}).get("taken_at")}
