"""Protected list (allowlist): IPs, hosts and accounts that APSOVIA must never block, isolate or disable.

Stored in Setting "protected" and edited by an Admin on the Threat Intel page. Every block, isolation
and account action checks it, whether started by an analyst, approved by a SOC Lead or run
automatically. Typical entries: office and VPN egress IPs, gateways, DNS, production servers,
executive and service accounts.
"""
import ipaddress

from soc.models import Setting

KEY = "protected"
LOOPBACK = ["127.0.0.0/8", "::1/128"]


def get():
    p = Setting.get(KEY) or {}
    return {"ips": p.get("ips", []), "hosts": p.get("hosts", []), "accounts": p.get("accounts", [])}


def parse(ips_text, hosts_text, accounts_text):
    """Validate the three textareas. Returns (dict, errors)."""
    def lines(t):
        return [x.strip() for x in (t or "").replace(",", "\n").splitlines() if x.strip()]
    ips, errors = [], []
    for x in lines(ips_text):
        try:
            ips.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            errors.append(f"'{x}' is not an IP address or range (e.g. 203.0.113.10 or 10.0.0.0/8)")
    hosts = sorted({x.lower() for x in lines(hosts_text)})
    accounts = sorted({x.lower() for x in lines(accounts_text)})
    return {"ips": sorted(set(ips)), "hosts": hosts, "accounts": accounts}, errors


def ip_protected(ip):
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    for net in get()["ips"] + LOOPBACK:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def host_protected(name):
    return str(name or "").strip().lower() in get()["hosts"]


def account_protected(name):
    n = str(name or "").strip().lower()
    return bool(n) and any(n == a or n.startswith(a + " ") for a in get()["accounts"])
