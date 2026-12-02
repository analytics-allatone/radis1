"""OS-level compliance benchmark (v9.1).

Judges an agent's posture report (agent/collectors/posture.py, schema 2) against
a CIS-Level-1-aligned list of checks per OS. Every check yields

    {id, title, reference, category, result, evidence, remediation}

with result pass | fail | not_applicable | unknown. Nothing is invented: a fact
the agent could not read makes the check `unknown — <why>` and unknown checks
never count toward the score (score = pass / (pass + fail) × 100).

`judge(posture)` is pure (unit-tested); `record(db, agent, posture, collected_at)`
stores one os_compliance_results row and is called from the posture ingest.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

BENCH_VERSION = "v1"

Judge = Callable[[dict], tuple[str, str]]       # posture → (result, evidence)


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    reference: str
    category: str
    judge: Judge
    remediation: str


def unknown(why: str) -> tuple[str, str]:
    return "unknown", f"unknown — {why}"


def _err(p: dict, key: str) -> str:
    e = (p.get("errors") or {}).get(key)
    be = ((p.get("bench") or {}).get("errors") or {}).get(key)
    return f"the agent could not read it ({(e or be)})" if (e or be) else "the agent did not report this fact"


def _bench(p: dict, key: str):
    b = p.get("bench")
    if not isinstance(b, dict):
        return None
    return b.get(key)


def _pf(ok: Optional[bool], good: str, bad: str, why_unknown: str = "") -> tuple[str, str]:
    if ok is None:
        return unknown(why_unknown or "not reported")
    return ("pass", good) if ok else ("fail", bad)


# ═══════════════════════════════ Windows ═══════════════════════════════════════
def w_av_on(p):
    av = p.get("antivirus")
    if not av:
        return unknown(_err(p, "defender"))
    prods = av.get("products") or []
    good = [x for x in prods if x.get("enabled") and x.get("realtime") is not False]
    if good:
        return "pass", "real-time protection on: " + ", ".join(sorted({x.get("name") or "?" for x in good}))
    if not prods and not (av.get("edr_processes") or []):
        return "fail", "no anti-malware product registered (SecurityCenter2 / Defender)"
    if av.get("edr_processes"):
        return "pass", "EDR process running: " + ", ".join(av["edr_processes"])
    return "fail", "; ".join(f"{x.get('name')}: {'on' if x.get('enabled') else 'OFF'}"
                             + (", real-time OFF" if x.get("realtime") is False else "") for x in prods)[:250]


def w_av_sigs(p):
    av = p.get("antivirus") or {}
    prods = [x for x in (av.get("products") or []) if x.get("enabled")]
    if not prods:
        return unknown("no enabled anti-malware product to check" if av else _err(p, "defender"))
    stale = [x for x in prods if x.get("up_to_date") is False]
    if stale:
        return "fail", "; ".join(f"{x.get('name')}: signatures {x.get('signature_age_days', '?')} day(s) old" for x in stale)
    known = [x for x in prods if x.get("up_to_date") is True]
    if not known:
        return unknown("the product does not report its signature age")
    return "pass", "; ".join(f"{x.get('name')}: signatures current"
                             + (f" ({x['signature_age_days']} d)" if x.get("signature_age_days") is not None else "") for x in known)


def w_firewall(p):
    fw = p.get("firewall") or {}
    if fw.get("enabled") is None:
        return unknown(_err(p, "firewall"))
    return _pf(fw["enabled"], f"all profiles on ({fw.get('detail')})", f"a profile is off: {fw.get('detail')}")


def w_bitlocker(p):
    de = p.get("disk_encryption") or {}
    if de.get("system_volume_encrypted") is None:
        return unknown(_err(p, "bitlocker"))
    return _pf(de["system_volume_encrypted"], "system volume protected by BitLocker",
               "system volume is not BitLocker-protected" + (f" ({de.get('detail')})" if de.get("detail") else ""))


def w_uac_on(p):
    u = _bench(p, "uac")
    if not u or u.get("enabled") is None:
        return unknown(_err(p, "uac"))
    return _pf(u["enabled"], "EnableLUA = 1", "EnableLUA = 0 — User Account Control is off")


def w_uac_prompt(p):
    u = _bench(p, "uac")
    if not u or u.get("consent_admin") is None:
        return unknown(_err(p, "uac"))
    c = u["consent_admin"]
    names = {0: "elevate without prompting", 1: "prompt for credentials on the secure desktop", 2: "prompt for consent on the secure desktop",
             3: "prompt for credentials", 4: "prompt for consent", 5: "prompt for consent for non-Windows binaries"}
    return _pf(c in (1, 2), f"ConsentPromptBehaviorAdmin = {c} ({names.get(c, '?')})",
               f"ConsentPromptBehaviorAdmin = {c} ({names.get(c, '?')})")


def w_smb1(p):
    h = p.get("hardening") or {}
    if h.get("smb1_enabled") is None:
        return unknown(_err(p, "smb1"))
    return _pf(not h["smb1_enabled"], "SMBv1 server protocol disabled", "SMBv1 server protocol is ENABLED")


def w_rdp_nla(p):
    r = p.get("remote_access") or {}
    if r.get("rdp_enabled") is None:
        return unknown(_err(p, "rdp"))
    if not r["rdp_enabled"]:
        return "not_applicable", "Remote Desktop is disabled"
    return _pf(r.get("rdp_nla"), "RDP requires Network Level Authentication", "RDP accepts connections without NLA")


def _pw(p):
    return p.get("password_policy") or {}


def w_pw_len(p):
    v = _pw(p).get("min_length")
    if v is None:
        return unknown(_err(p, "secedit"))
    return _pf(v >= 14, f"minimum password length {v}", f"minimum password length {v} (CIS: 14 or more)")


def w_pw_complex(p):
    v = _pw(p).get("complexity")
    if v is None:
        return unknown("complexity is only readable through secedit (local security policy export)")
    return _pf(v, "password complexity enabled", "password complexity disabled")


def w_pw_age(p):
    v = _pw(p).get("max_age_days")
    if v is None:
        return unknown(_err(p, "secedit"))
    return _pf(0 < v <= 365, f"maximum password age {v} days", f"maximum password age {v if v else 'unlimited'} (CIS: 1–365 days)")


def w_pw_hist(p):
    v = _pw(p).get("history")
    if v is None:
        return unknown("password history is only readable through secedit")
    return _pf(v >= 24, f"{v} passwords remembered", f"{v} passwords remembered (CIS: 24 or more)")


def w_lock_thr(p):
    v = _pw(p).get("lockout_threshold")
    if v is None:
        return unknown(_err(p, "secedit"))
    return _pf(0 < v <= 5, f"lockout after {v} invalid attempts", f"lockout threshold {v if v else 'never'} (CIS: 1–5 attempts)")


def w_lock_dur(p):
    v = _pw(p).get("lockout_duration_min")
    if v is None:
        return unknown(_err(p, "secedit"))
    return _pf(v == 0 or v >= 15, f"lockout duration {v or 'until an administrator unlocks'} min", f"lockout duration {v} min (CIS: 15 or more)")


def _audit(p, sub: str, want: tuple[str, ...]):
    a = _bench(p, "audit_policy")
    if a is None:
        return unknown(_err(p, "auditpol"))
    v = a.get(sub)
    if v is None:
        return unknown(f"subcategory '{sub}' not in the auditpol output (non-English Windows?)")
    return _pf(v in want, f"{sub}: {v}", f"{sub}: {v} (CIS: {' or '.join(want)})")


def w_aud_cred(p):
    return _audit(p, "Credential Validation", ("Success and Failure",))


def w_aud_logon(p):
    return _audit(p, "Logon", ("Success and Failure",))


def w_aud_acct(p):
    return _audit(p, "User Account Management", ("Success and Failure",))


def w_aud_proc(p):
    return _audit(p, "Process Creation", ("Success", "Success and Failure"))


def w_aud_polchg(p):
    return _audit(p, "Audit Policy Change", ("Success", "Success and Failure"))


def w_aud_priv(p):
    return _audit(p, "Sensitive Privilege Use", ("Success and Failure",))


def w_autoupdate(p):
    au = _bench(p, "auto_update")
    if not au:
        return unknown(_err(p, "auto_update"))
    opt = {2: "notify before download", 3: "auto download, notify to install", 4: "auto download and schedule install", 5: "local admin chooses"}
    desc = (f"AUOptions {au.get('au_options')} ({opt.get(au.get('au_options'), 'not configured — Windows default')}), "
            f"wuauserv {au.get('service_start')}/{au.get('service_status')}")
    if au.get("policy_disabled"):
        return "fail", "policy NoAutoUpdate = 1 — automatic updates are disabled; " + desc
    return _pf(au.get("enabled"), desc, "automatic updates disabled: " + desc)


def w_admins(p):
    a = p.get("admins") or {}
    if a.get("members") is None:
        return unknown(_err(p, "local_admins"))
    extra = a.get("non_builtin_users") or []
    n = len(a.get("members") or [])
    if extra:
        return "fail", f"{len(extra)} non-built-in user(s) in Administrators: {', '.join(extra[:8])}" + (" …" if len(extra) > 8 else "")
    return "pass", f"Administrators has {n} member(s), all built-in or domain groups"


def w_guest(p):
    h = p.get("hardening") or {}
    if h.get("guest_enabled") is None:
        return unknown(_err(p, "builtin_accounts"))
    return _pf(not h["guest_enabled"], "Guest account disabled", "Guest account is ENABLED")


def w_builtin_admin(p):
    h = p.get("hardening") or {}
    if h.get("builtin_admin_enabled") is None:
        return unknown(_err(p, "builtin_accounts"))
    return _pf(not h["builtin_admin_enabled"], "built-in Administrator (RID 500) disabled", "built-in Administrator (RID 500) is enabled")


def w_screen_lock(p):
    s = p.get("screen_lock") or {}
    t = s.get("timeout_seconds")
    if t is None and s.get("secure") is None:
        return unknown(_err(p, "screen_lock"))
    if not s.get("secure") or not t:
        return "fail", f"no inactivity lock enforced ({s.get('source') or 'nothing configured'})"
    return _pf(t <= 900, f"locks after {t} s ({s.get('source')})", f"locks after {t} s ({s.get('source')}; CIS: 900 s or less)")


def w_llmnr(p):
    n = _bench(p, "name_resolution")
    if not n:
        return unknown(_err(p, "name_resolution"))
    if n.get("llmnr_policy") is None:
        return "fail", "EnableMulticastNameResolution not set — LLMNR enabled by default"
    return _pf(n.get("llmnr_disabled"), "LLMNR disabled by policy", f"EnableMulticastNameResolution = {n.get('llmnr_policy')}")


def w_netbios(p):
    n = _bench(p, "name_resolution")
    if not n:
        return unknown(_err(p, "name_resolution"))
    if not n.get("netbios_interfaces"):
        return unknown("no NetBT interface keys found")
    return _pf(n.get("netbios_disabled_all"), f"NetBIOS over TCP/IP disabled on all {n['netbios_interfaces']} interface(s)",
               f"NetBIOS over TCP/IP enabled on {n.get('netbios_enabled_count')} of {n['netbios_interfaces']} interface(s)")


def w_ps_sbl(p):
    ps = _bench(p, "powershell_logging")
    if ps is None:
        return unknown(_err(p, "powershell_logging"))
    return _pf(bool(ps.get("script_block")), "script block logging enabled", "EnableScriptBlockLogging not set to 1")


def w_ps_transcript(p):
    ps = _bench(p, "powershell_logging")
    if ps is None:
        return unknown(_err(p, "powershell_logging"))
    return _pf(bool(ps.get("transcription")), "PowerShell transcription enabled", "EnableTranscripting not set to 1")


def w_time(p):
    t = p.get("time_sync") or {}
    if t.get("synchronized") is None:
        return unknown(_err(p, "time"))
    return _pf(t["synchronized"], f"clock synchronised ({t.get('source')})", f"clock NOT synchronised ({t.get('source')})")


WINDOWS_CHECKS: list[Check] = [
    Check("WIN-AV-01", "Anti-malware with real-time protection is running", "CIS Win 18.10.42.x / 18.10.43.x (Defender)", "Malware defence", w_av_on,
          "Turn on Microsoft Defender Antivirus (or the approved EDR) with real-time protection; remove the tamper that disabled it."),
    Check("WIN-AV-02", "Anti-malware signatures are current", "CIS Win 18.10.42.x (signature updates)", "Malware defence", w_av_sigs,
          "Let the product update its definitions (Windows Update / the vendor's update channel); check proxy and WSUS settings."),
    Check("WIN-FW-01", "Windows Firewall on for Domain, Private and Public profiles", "CIS Win 9.1.1, 9.2.1, 9.3.1", "Network", w_firewall,
          "Set-NetFirewallProfile -All -Enabled True, or enforce it through the Windows Defender Firewall GPO."),
    Check("WIN-ENC-01", "System volume encrypted with BitLocker", "CIS Win 18.10.9.1.x (BitLocker drive encryption)", "Data protection", w_bitlocker,
          "Enable BitLocker on the OS drive (TPM + PIN where possible) and escrow the recovery key in AD / Entra ID."),
    Check("WIN-UAC-01", "User Account Control enabled", "CIS Win 2.3.17.6 (Run all administrators in Admin Approval Mode)", "Accounts", w_uac_on,
          "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 1 (GPO: Security Options)."),
    Check("WIN-UAC-02", "Administrators are prompted on the secure desktop", "CIS Win 2.3.17.2 (Behavior of the elevation prompt for administrators)", "Accounts", w_uac_prompt,
          "Set ConsentPromptBehaviorAdmin to 2 (prompt for consent on the secure desktop) or 1 (prompt for credentials)."),
    Check("WIN-SMB-01", "SMBv1 server disabled", "CIS Win 18.4.3 / 18.3.x (Configure SMB v1 server)", "Network", w_smb1,
          "Set-SmbServerConfiguration -EnableSMB1Protocol $false and remove the SMB1Protocol Windows feature."),
    Check("WIN-RDP-01", "Remote Desktop requires Network Level Authentication", "CIS Win 18.10.57.3.9.x (Require user authentication for remote connections)", "Remote access", w_rdp_nla,
          "Enable 'Require user authentication for remote connections by using NLA' (System → Remote Desktop → advanced)."),
    Check("WIN-PW-01", "Minimum password length 14 or more", "CIS Win 1.1.4", "Password policy", w_pw_len,
          "Account Policies → Password Policy → Minimum password length = 14 (domain policy for domain accounts)."),
    Check("WIN-PW-02", "Password complexity required", "CIS Win 1.1.5", "Password policy", w_pw_complex,
          "Account Policies → Password Policy → Password must meet complexity requirements = Enabled."),
    Check("WIN-PW-03", "Maximum password age 365 days or less", "CIS Win 1.1.2", "Password policy", w_pw_age,
          "Account Policies → Password Policy → Maximum password age between 1 and 365 days."),
    Check("WIN-PW-04", "Password history 24 or more", "CIS Win 1.1.1", "Password policy", w_pw_hist,
          "Account Policies → Password Policy → Enforce password history = 24."),
    Check("WIN-LOCK-01", "Account lockout threshold 5 or fewer attempts", "CIS Win 1.2.2", "Password policy", w_lock_thr,
          "Account Policies → Account Lockout Policy → Account lockout threshold = 5 (or fewer, not 0)."),
    Check("WIN-LOCK-02", "Account lockout duration 15 minutes or more", "CIS Win 1.2.1", "Password policy", w_lock_dur,
          "Account Policies → Account Lockout Policy → Account lockout duration = 15 or more."),
    Check("WIN-AUD-01", "Audit Credential Validation (success and failure)", "CIS Win 17.1.1", "Audit policy", w_aud_cred,
          "auditpol /set /subcategory:\"Credential Validation\" /success:enable /failure:enable (Advanced Audit Policy GPO)."),
    Check("WIN-AUD-02", "Audit Logon (success and failure)", "CIS Win 17.5.4", "Audit policy", w_aud_logon,
          "auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable."),
    Check("WIN-AUD-03", "Audit User Account Management (success and failure)", "CIS Win 17.2.6", "Audit policy", w_aud_acct,
          "auditpol /set /subcategory:\"User Account Management\" /success:enable /failure:enable."),
    Check("WIN-AUD-04", "Audit Process Creation (success)", "CIS Win 17.3.2", "Audit policy", w_aud_proc,
          "auditpol /set /subcategory:\"Process Creation\" /success:enable; also enable command-line auditing (18.9.3.1)."),
    Check("WIN-AUD-05", "Audit Audit Policy Change (success)", "CIS Win 17.7.1", "Audit policy", w_aud_polchg,
          "auditpol /set /subcategory:\"Audit Policy Change\" /success:enable."),
    Check("WIN-AUD-06", "Audit Sensitive Privilege Use (success and failure)", "CIS Win 17.8.1", "Audit policy", w_aud_priv,
          "auditpol /set /subcategory:\"Sensitive Privilege Use\" /success:enable /failure:enable."),
    Check("WIN-WU-01", "Automatic Windows updates enabled", "CIS Win 18.10.92.2.1 (Configure Automatic Updates: Enabled)", "Patching", w_autoupdate,
          "GPO Windows Update → Configure Automatic Updates = Enabled (option 4: auto download and schedule); do not set NoAutoUpdate."),
    Check("WIN-ADM-01", "Only built-in / domain administrative accounts in local Administrators", "CIS Win 2.2 (user rights) / RBI CSF §8", "Accounts", w_admins,
          "Remove end-user accounts from the local Administrators group; use LAPS and just-in-time elevation."),
    Check("WIN-ACC-01", "Guest account disabled", "CIS Win 2.3.1.2 (Accounts: Guest account status)", "Accounts", w_guest,
          "Security Options → Accounts: Guest account status = Disabled."),
    Check("WIN-ACC-02", "Built-in Administrator account disabled", "CIS Win 2.3.1.1 (Accounts: Administrator account status)", "Accounts", w_builtin_admin,
          "Security Options → Accounts: Administrator account status = Disabled (use named admin accounts / LAPS)."),
    Check("WIN-LOCK-03", "Screen locks after 15 minutes of inactivity or less", "CIS Win 2.3.7.3 (Machine inactivity limit ≤ 900 s)", "Session", w_screen_lock,
          "Security Options → Interactive logon: Machine inactivity limit = 900 seconds (or a secure screen saver policy)."),
    Check("WIN-NET-01", "LLMNR disabled", "CIS Win 18.6.4.1 (Turn off multicast name resolution)", "Network", w_llmnr,
          "GPO Network → DNS Client → Turn off multicast name resolution = Enabled (EnableMulticastNameResolution = 0)."),
    Check("WIN-NET-02", "NetBIOS over TCP/IP disabled on every interface", "CIS Win 18.6.4.x / NetBT hardening", "Network", w_netbios,
          "Set NetbiosOptions = 2 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_* (or by DHCP option)."),
    Check("WIN-PS-01", "PowerShell script block logging enabled", "CIS Win 18.10.87.1 (Turn on PowerShell Script Block Logging)", "Logging", w_ps_sbl,
          "GPO Windows PowerShell → Turn on PowerShell Script Block Logging = Enabled."),
    Check("WIN-PS-02", "PowerShell transcription enabled", "CIS Win 18.10.87.2 (Turn on PowerShell Transcription)", "Logging", w_ps_transcript,
          "GPO Windows PowerShell → Turn on PowerShell Transcription = Enabled, with a protected output directory."),
    Check("WIN-TIME-01", "System clock synchronised with a time source", "CIS Win 18.9.51.1.x (Windows Time service) / RBI CSF §16", "Logging", w_time,
          "Configure w32time against the domain hierarchy or an internal NTP server and keep the service running."),
]


# ════════════════════════════════ Linux ════════════════════════════════════════
def _ra(p):
    return p.get("remote_access") or {}


def l_ssh_root(p):
    r = _ra(p)
    if not r.get("ssh_installed"):
        return "not_applicable", "sshd is not installed"
    v = r.get("ssh_permit_root_login")
    if v is None:
        return unknown("PermitRootLogin not readable (sshd -T needs root; sshd_config has no explicit value — OpenSSH default is prohibit-password)")
    return _pf(str(v).lower() in ("no", "prohibit-password", "without-password", "forced-commands-only"),
               f"PermitRootLogin {v}", f"PermitRootLogin {v}")


def l_ssh_pw(p):
    r = _ra(p)
    if not r.get("ssh_installed"):
        return "not_applicable", "sshd is not installed"
    v = r.get("ssh_password_auth")
    if v is None:
        return unknown("PasswordAuthentication not readable (sshd -T needs root; default is yes)")
    return _pf(str(v).lower() == "no", "PasswordAuthentication no (keys only)", f"PasswordAuthentication {v}")


def l_ssh_proto(p):
    r = _ra(p)
    if not r.get("ssh_installed"):
        return "not_applicable", "sshd is not installed"
    proto = r.get("ssh_protocol")
    ver = r.get("ssh_version")
    if proto and "1" in str(proto).split(","):
        return "fail", f"Protocol {proto} allows SSH-1"
    if proto:
        return "pass", f"Protocol {proto}" + (f" ({ver})" if ver else "")
    if ver:
        return "pass", f"{ver} — SSH-2 only (protocol 1 removed in OpenSSH 7.4)"
    return unknown("neither a Protocol directive nor the OpenSSH version could be read")


def l_ssh_tries(p):
    r = _ra(p)
    if not r.get("ssh_installed"):
        return "not_applicable", "sshd is not installed"
    v = r.get("ssh_max_auth_tries")
    if v is None:
        return unknown("MaxAuthTries not readable (sshd -T needs root; default is 6)")
    try:
        n = int(v)
    except ValueError:
        return unknown(f"MaxAuthTries '{v}' is not a number")
    return _pf(n <= 4, f"MaxAuthTries {n}", f"MaxAuthTries {n} (CIS: 4 or less)")


def l_firewall(p):
    fw = p.get("firewall") or {}
    if fw.get("enabled") is None:
        return unknown(_err(p, "firewall"))
    return _pf(fw["enabled"], fw.get("detail") or "host firewall active", fw.get("detail") or "no host firewall active")


def l_mac(p):
    h = p.get("hardening") or {}
    se = h.get("selinux")
    aa = _bench(p, "apparmor") or {}
    if se:
        return _pf(str(se).lower() == "enforcing", f"SELinux {se}", f"SELinux {se} (CIS: Enforcing)")
    if aa.get("enabled") is not None:
        n = aa.get("enforced_profiles")
        return _pf(bool(aa["enabled"]) and (n is None or n > 0),
                   f"AppArmor enabled, {n if n is not None else '?'} profile(s) in enforce mode",
                   f"AppArmor {'enabled with no enforced profile' if aa['enabled'] else 'disabled'}")
    if "hardening" not in p:
        return unknown(_err(p, "hardening"))
    return "fail", "neither SELinux nor AppArmor is active"


def l_auditd(p):
    h = p.get("hardening") or {}
    if h.get("auditd_running") is None:
        return unknown(_err(p, "hardening"))
    return _pf(h["auditd_running"], "auditd is active", "auditd is not running")


def l_pw_age(p):
    v = _pw(p).get("max_age_days")
    if v is None:
        return unknown("PASS_MAX_DAYS not found in /etc/login.defs")
    return _pf(0 < v <= 365, f"PASS_MAX_DAYS {v}", f"PASS_MAX_DAYS {v} (CIS: 365 or less, not unlimited)")


def l_pw_len(p):
    v = _pw(p).get("min_length")
    if v is None:
        return unknown("no minlen in pwquality.conf / PAM and no PASS_MIN_LEN in login.defs")
    return _pf(v >= 14, f"minimum length {v}", f"minimum length {v} (CIS: 14 or more)")


def l_pw_complex(p):
    pw = _pw(p)
    if pw.get("complexity") is None:
        return unknown("pwquality settings not readable")
    return _pf(pw["complexity"], "pwquality requires 3+ character classes", "no complexity requirement (minclass < 3 and fewer than 3 credits)")


def l_lockout(p):
    pw = _pw(p)
    if "lockout_threshold" not in pw:
        return unknown("PAM configuration not readable")
    v = pw.get("lockout_threshold") or 0
    return _pf(0 < v <= 5, f"faillock/tally deny={v}", f"lockout {'not configured' if not v else f'deny={v}'} (CIS: 5 or fewer)")


def l_sudo_nopasswd(p):
    g = _bench(p, "sudo_nopasswd")
    if g is None:
        return unknown(_err(p, "sudo_nopasswd"))
    if g:
        return "fail", f"{len(g)} NOPASSWD grant(s): " + "; ".join(g[:3])
    return "pass", "no NOPASSWD grant in sudoers / sudoers.d"


def l_path_ww(p):
    w = _bench(p, "path_writable")
    if w is None:
        return unknown(_err(p, "path_writable"))
    bad = w.get("world_writable") or []
    if bad:
        return "fail", f"{len(bad)} world-writable entries in PATH: " + ", ".join(bad[:4])
    return "pass", f"no world-writable file or directory in PATH ({w.get('checked', 0)} entries checked)"


def l_time(p):
    return w_time(p)


def l_unattended(p):
    u = _bench(p, "unattended_upgrades")
    if u is None:
        return unknown(_err(p, "unattended_upgrades"))
    if u.get("enabled"):
        return "pass", "enabled: " + ", ".join(u.get("units") or [])
    return "fail", "no automatic update mechanism enabled (dnf-automatic, yum-cron, unattended-upgrades)"


def l_core(p):
    c = _bench(p, "core_dumps")
    if c is None:
        return unknown(_err(p, "core_dumps"))
    ev = f"limits '* hard core 0' {'present' if c.get('hard_core_0') else 'missing'}, fs.suid_dumpable={c.get('suid_dumpable')}" \
         + (f", systemd Storage={c.get('systemd_storage')}" if c.get("systemd_storage") else "")
    return _pf(bool(c.get("restricted")), ev, ev)


def l_umask(p):
    u = _bench(p, "umask")
    if u is None:
        return unknown(_err(p, "umask"))
    vals = [v for v in (u.get("login_defs"), u.get("shell")) if v]
    if not vals:
        return unknown("no UMASK in login.defs and no umask in the shell profiles")

    def ok(v):
        try:
            m = int(v, 8)
        except ValueError:
            return False
        return (m & 0o027) == 0o027
    good = [v for v in vals if ok(v)]
    ev = f"login.defs UMASK {u.get('login_defs') or '—'}, shell umask {u.get('shell') or '—'}"
    return _pf(len(good) == len(vals), ev, ev + " (CIS: 027 or stricter)")


def l_services(p):
    l = _bench(p, "listening")
    if l is None or not l.get("available"):
        return unknown(_err(p, "listening") if l is None else f"ss not available ({l.get('error') or 'not installed'})")
    risky = l.get("risky") or []
    if risky:
        return "fail", "insecure legacy services listening: " + ", ".join(f"{r['service']} ({r['proto']}/{r['port']} on {r['addr']})" for r in risky[:6])
    return "pass", f"{l.get('count', 0)} listening socket(s), none of telnet/ftp/tftp/rsh/rpcbind/nfs/vnc/x11 on a non-loopback address"


def l_uid0(p):
    a = p.get("admins") or {}
    if "extra_uid0" not in a:
        return unknown(_err(p, "admins"))
    extra = a.get("extra_uid0") or []
    return _pf(not extra, "root is the only UID 0 account", f"extra UID 0 account(s): {', '.join(extra)}")


def l_tmout(p):
    s = p.get("screen_lock") or {}
    t = s.get("timeout_seconds")
    if "secure" not in s:
        return unknown(_err(p, "screen_lock"))
    if not t:
        return "fail", "no shell TMOUT configured"
    return _pf(t <= 900, f"TMOUT {t} s ({s.get('source')})", f"TMOUT {t} s (CIS: 900 or less)")


LINUX_CHECKS: list[Check] = [
    Check("LNX-SSH-01", "SSH root login disabled", "CIS Linux 5.2.10 (PermitRootLogin)", "Remote access", l_ssh_root,
          "Set PermitRootLogin no in /etc/ssh/sshd_config and restart sshd; administer through named users with sudo."),
    Check("LNX-SSH-02", "SSH password authentication disabled (keys only)", "CIS Linux 5.2 (SSH hardening guidance)", "Remote access", l_ssh_pw,
          "Deploy SSH keys for every administrator, then set PasswordAuthentication no and restart sshd."),
    Check("LNX-SSH-03", "SSH protocol 2 only", "CIS Linux 5.2.4 (Protocol 2)", "Remote access", l_ssh_proto,
          "Remove any 'Protocol 1' directive; upgrade OpenSSH to 7.4 or newer, which supports SSH-2 only."),
    Check("LNX-SSH-04", "SSH MaxAuthTries 4 or less", "CIS Linux 5.2.7", "Remote access", l_ssh_tries,
          "Set MaxAuthTries 4 in /etc/ssh/sshd_config and restart sshd."),
    Check("LNX-FW-01", "Host firewall active", "CIS Linux 3.5.x (firewalld / nftables / iptables)", "Network", l_firewall,
          "Enable firewalld (systemctl enable --now firewalld) or an nftables/iptables ruleset with a default-deny input chain."),
    Check("LNX-MAC-01", "SELinux enforcing or AppArmor enforcing", "CIS Linux 1.6.1.x / 1.7.1.x", "Mandatory access control", l_mac,
          "Set SELINUX=enforcing in /etc/selinux/config (setenforce 1), or enable AppArmor with its profiles in enforce mode."),
    Check("LNX-AUD-01", "auditd running", "CIS Linux 4.1.1.x", "Logging", l_auditd,
          "dnf install audit; systemctl enable --now auditd; load the CIS audit rules."),
    Check("LNX-PW-01", "Password expiry 365 days or less", "CIS Linux 5.5.1.1 (PASS_MAX_DAYS)", "Password policy", l_pw_age,
          "Set PASS_MAX_DAYS 365 (or your policy value) in /etc/login.defs and apply with chage -M to existing users."),
    Check("LNX-PW-02", "Minimum password length 14 or more", "CIS Linux 5.5.1 (pwquality minlen)", "Password policy", l_pw_len,
          "Set minlen = 14 in /etc/security/pwquality.conf."),
    Check("LNX-PW-03", "Password complexity enforced", "CIS Linux 5.5.1 (pwquality minclass / credits)", "Password policy", l_pw_complex,
          "Set minclass = 4 (or dcredit/ucredit/lcredit/ocredit = -1) in /etc/security/pwquality.conf."),
    Check("LNX-PW-04", "Account lockout after 5 or fewer failed logins", "CIS Linux 5.5.2 / 5.4.2 (pam_faillock)", "Password policy", l_lockout,
          "Enable pam_faillock with deny = 5 and unlock_time = 900 (authselect enable-feature with-faillock on RHEL)."),
    Check("LNX-SUDO-01", "No passwordless sudo", "CIS Linux 5.3.4 (sudo re-authentication)", "Accounts", l_sudo_nopasswd,
          "Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d/*; service accounts should use narrowly scoped Cmnd_Alias entries."),
    Check("LNX-ADM-01", "root is the only UID 0 account", "CIS Linux 6.2.x (Ensure root is the only UID 0 account)", "Accounts", l_uid0,
          "Delete or renumber any other UID 0 account in /etc/passwd."),
    Check("LNX-FS-01", "No world-writable files or directories in PATH", "CIS Linux 6.1.10 / 5.4.4 (root PATH integrity)", "File system", l_path_ww,
          "chmod o-w on the listed entries; verify the package that owns them."),
    Check("LNX-TIME-01", "System clock synchronised (chrony / ntp / timesyncd)", "CIS Linux 2.1.1.x", "Logging", l_time,
          "Enable chronyd (systemctl enable --now chronyd) against an internal NTP source."),
    Check("LNX-UPD-01", "Automatic security updates configured", "CIS Linux 1.9 (ensure updates are installed) — guidance", "Patching", l_unattended,
          "Enable dnf-automatic (apply_updates = yes, security only if preferred) or unattended-upgrades on Debian/Ubuntu."),
    Check("LNX-CORE-01", "Core dumps restricted", "CIS Linux 1.5.1 / 1.6.x", "Hardening", l_core,
          "Add '* hard core 0' to /etc/security/limits.conf, set fs.suid_dumpable = 0 (sysctl) and Storage=none in /etc/systemd/coredump.conf."),
    Check("LNX-UMASK-01", "Default user umask 027 or stricter", "CIS Linux 5.4.5 / 5.6.5", "Hardening", l_umask,
          "Set UMASK 027 in /etc/login.defs and umask 027 in /etc/profile and /etc/bashrc."),
    Check("LNX-SVC-01", "No insecure legacy services listening", "CIS Linux 2.2.x (telnet, ftp, tftp, rsh, rpcbind, nfs, X11, VNC)", "Services", l_services,
          "Stop and remove the listed service (systemctl disable --now …; dnf remove …) or bind it to localhost behind SSH."),
    Check("LNX-SESS-01", "Shell inactivity timeout 15 minutes or less", "CIS Linux 5.4.5 / 5.6.3 (TMOUT)", "Session", l_tmout,
          "Add 'readonly TMOUT=900; export TMOUT' to /etc/profile.d/tmout.sh."),
]

CHECKS = {"windows": WINDOWS_CHECKS, "linux": LINUX_CHECKS}


def benchmark_name(os_family: str) -> str:
    return f"RADIS OS benchmark (CIS Level 1 aligned) {os_family} {BENCH_VERSION}"


def judge(posture: dict) -> dict:
    """Pure: posture dict → {benchmark, os_family, score, passed, failed, unknown, not_applicable, results}."""
    fam = (posture or {}).get("os_family")
    checks = CHECKS.get(fam or "", [])
    results = []
    counts = {"pass": 0, "fail": 0, "unknown": 0, "not_applicable": 0}
    if not checks:
        return {"benchmark": None, "os_family": fam, "score": None, "passed": 0, "failed": 0, "unknown": 0,
                "not_applicable": 0, "results": [], "note": f"no benchmark for os_family {fam!r}"}
    for c in checks:
        try:
            res, ev = c.judge(posture)
        except Exception as e:                                    # noqa: BLE001 — one bad fact never hides the rest
            res, ev = unknown(f"judge error: {e}")
        if res not in counts:
            res, ev = unknown(f"invalid result {res!r}")
        counts[res] += 1
        results.append({"id": c.id, "title": c.title, "reference": c.reference, "category": c.category,
                        "result": res, "evidence": ev, "remediation": c.remediation if res != "pass" else None})
    judged = counts["pass"] + counts["fail"]
    score = round(100.0 * counts["pass"] / judged, 1) if judged else None
    return {"benchmark": benchmark_name(fam), "os_family": fam, "score": score, "passed": counts["pass"],
            "failed": counts["fail"], "unknown": counts["unknown"], "not_applicable": counts["not_applicable"],
            "results": results}


async def record(db, agent_name: str, posture: dict, collected_at: Optional[datetime] = None) -> Optional[dict]:
    """Judge the posture and append one os_compliance_results row. Returns the judgement (or None when not judged)."""
    from models.compliance_model import OsComplianceResults
    j = judge(posture)
    if not j.get("benchmark"):
        return None
    db.add(OsComplianceResults(ts=datetime.now(timezone.utc), agent_name=agent_name, os_family=j["os_family"],
                               benchmark=j["benchmark"], score=j["score"], passed=j["passed"], failed=j["failed"],
                               unknown=j["unknown"], not_applicable=j["not_applicable"], results=j["results"],
                               collected_at=collected_at))
    return j
