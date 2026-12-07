"""Role-based access control. The matrix itself lives in catalog.PERM (shown on the IAM page)."""
from soc import catalog as C

# Page (URL name) -> resource from catalog.RES.
PAGE_RES = {
    "dashboard": "SIEM", "flow": "SIEM", "events": "SIEM", "events_export": "SIEM", "engine": "SIEM", "siem": "SIEM", "threat": "SIEM",
    "intel": "SIEM", "mitre": "SIEM", "sources": "SIEM", "assets": "SIEM", "assets_import": "SIEM", "assets_csv": "SIEM",
    "alerts": "Alert", "alerts_export": "Alert", "cases": "Alert", "resp": "Alert", "verify": "Alert", "ir": "Alert", "notifications": "Alert",
    "fw": "Firewall", "dlp": "DLP", "vuln": "Vuln", "vuln_import": "Vuln", "iam": "IAM",
    "risk": "Audit", "std": "Audit", "audit": "Audit", "audit_export": "Audit", "notifications_log": "Audit",
}
TAB_RES = dict(PAGE_RES, std0="Audit", std1="Audit", std2="Audit", std3="Audit")

# Action key -> (resource, level). "W" needs RW, "R" needs at least R, "LEAD" needs RW + SOC Lead.
_A = {
    ("Alert", "W"): "ast afp blk iso case inew iack iadv iesc icomm inote itask iblk iblkall iiso iunis icred ipir iown isev "
                    "ireopen exe cancel ver chk pbdone pbact pbchk pbsw",
    ("Alert", "R"): "nall nread",
    ("Alert", "LEAD"): "apv rej rauto obs_toggle breaker_reset",
    ("Firewall", "W"): "blkip unb fwt ips ddon ddoff",
    ("Vuln", "W"): "patch scan scs vuln_add vuln_del asset_save asset_del asset_prot",
    ("IAM", "W"): "mfa revoke susp term pol acct_role acct_lead acct_susp acct_mfareset acct_pwreset acct_endall acct_end acct_new acct_del acct_reqdone acct_rs_cancel acct_rs_apply prot_save",
    ("DLP", "W"): "dlpa dlpt rot",
    ("DLP", "R"): "dlpscan",
    ("SIEM", "W"): "rule sim rand sim_toggle src_add src_toggle src_token src_del",
    ("SIEM", "R"): "look",
    ("Audit", "GOV"): "risk_save risk_del ctl_save",
}
ACTION_RULE = {k: rl for rl, ks in _A.items() for k in ks.split()}


def role_of(user):
    if not user.is_authenticated:
        return None, False
    p = getattr(user, "soc", None)
    if p is None:
        return ("Admin", True) if user.is_superuser else ("Viewer", False)
    return p.role, p.soc_lead


def level(user, res):
    role, _ = role_of(user)
    if role is None:
        return "—"
    return C.PERM[role][C.RES.index(res)]


def can_read(user, res):
    return level(user, res) in ("R", "RW")


def can_write(user, res):
    return level(user, res) == "RW"


def can_action(user, key):
    """Returns None if allowed, otherwise a reason string."""
    rule = ACTION_RULE.get(key)
    if rule is None:
        return "This action is not permitted"
    res, need = rule
    if need == "GOV":  # governance records (risk register, control assessments): Admin or SOC Lead
        role, lead = role_of(user)
        return None if role == "Admin" or lead else "Only an Admin or the SOC Lead can change governance records"
    if need == "R":
        return None if can_read(user, res) else f"Your role has no access to {res}"
    if not can_write(user, res):
        return f"Your role has read-only access to {res}" if can_read(user, res) else f"Your role has no access to {res}"
    if need == "LEAD" and not role_of(user)[1]:
        return "Only the SOC Lead can do this"
    return None


def denied_actions(user):
    return sorted(k for k in ACTION_RULE if can_action(user, k))


def home_for(user):
    for key, _ in C.TABS:
        if can_read(user, TAB_RES[key]):
            return key
    return None
