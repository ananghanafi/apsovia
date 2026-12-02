"""Asset inventory: validation, CSV import/export, and keeping the host list and the protected list in step.

An asset's name is the host name used by logs, alerts and the Isolate action; its IPs link network logs to it.
A protected asset (name and IPs) is put on the protected list, so nothing can block, isolate or disable it.
"""
import csv
import io
import ipaddress
import re

from soc import protect
from soc.models import Asset, Host, Setting

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
KINDS = dict(Asset.KINDS)
CRITS = dict(Asset.CRIT)

# CSV header aliases (English and Indonesian), lower-case, spaces/underscores ignored
COLS = {
    "name": ["name", "hostname", "host", "nama", "namaperangkat", "namahost", "asset", "aset", "device", "perangkat"],
    "ips": ["ip", "ips", "ipaddress", "ipaddresses", "alamatip", "address"],
    "kind": ["type", "kind", "jenis", "tipe", "kategori", "category"],
    "os": ["os", "operatingsystem", "sistemoperasi"],
    "owner": ["owner", "pic", "pemilik", "penanggungjawab", "responsible"],
    "location": ["location", "lokasi", "site", "ruang", "ruangan"],
    "criticality": ["criticality", "kritikalitas", "tingkat", "tingkatkepentingan", "prioritas", "priority", "importance"],
    "protected": ["protected", "dilindungi", "lindungi"],
    "notes": ["notes", "note", "keterangan", "catatan", "description", "deskripsi"],
}
KIND_WORDS = {"server": "server", "srv": "server", "database": "database", "db": "database", "pc": "workstation",
              "workstation": "workstation", "desktop": "workstation", "komputer": "workstation", "laptop": "laptop",
              "notebook": "laptop", "firewall": "firewall", "fw": "firewall", "switch": "network", "router": "network",
              "network": "network", "jaringan": "network", "wifi": "network", "ap": "network", "access point": "network",
              "waf": "security", "ips": "security", "edr": "security", "security": "security", "cloud": "cloud",
              "vm": "cloud", "virtual": "cloud", "printer": "iot", "cctv": "iot", "iot": "iot", "camera": "iot", "other": "other",
              "lainnya": "other", "lain": "other"}
CRIT_WORDS = {"critical": "critical", "kritis": "critical", "sangat penting": "critical", "high": "high", "tinggi": "high",
              "penting": "high", "medium": "medium", "sedang": "medium", "menengah": "medium", "normal": "medium",
              "low": "low", "rendah": "low"}
YES = {"1", "yes", "y", "true", "ya", "iya", "x", "v", "✓"}


def parse_ips(text):
    """'10.0.0.5, 10.0.0.6' -> (['10.0.0.5', '10.0.0.6'], errors)."""
    out, errors = [], []
    for part in re.split(r"[,\s;/]+", text or ""):
        if not part:
            continue
        try:
            ip = str(ipaddress.ip_address(part))
            if ip not in out:
                out.append(ip)
        except ValueError:
            errors.append(f"'{part[:40]}' is not an IP address")
    return out[:16], errors


def clean(data):
    """Validate one asset (dict of strings). Returns (fields, errors)."""
    errors = []
    name = (data.get("name") or "").strip()
    if not NAME_RE.match(name):
        errors.append("Name: the host name, 1-64 letters, digits, dot, dash or underscore (no spaces)")
    ips, e = parse_ips(data.get("ips", ""))
    errors += e
    kind = (data.get("kind") or "server").strip().lower()
    kind = kind if kind in KINDS else KIND_WORDS.get(kind, None)
    if kind is None:
        errors.append(f"Type '{data.get('kind')}' is not known ({', '.join(KINDS)})")
    crit = (data.get("criticality") or "medium").strip().lower()
    crit = crit if crit in CRITS else CRIT_WORDS.get(crit, None)
    if crit is None:
        errors.append(f"Criticality '{data.get('criticality')}' is not known (critical, high, medium, low)")
    prot = data.get("protected")
    prot = prot if isinstance(prot, bool) else str(prot or "").strip().lower() in YES
    f = {"name": name, "ips": ips, "kind": kind or "other", "criticality": crit or "medium", "protected": prot,
         **{k: (data.get(k) or "").strip()[:n] for k, n in (("os", 64), ("owner", 64), ("location", 64), ("notes", 300))}}
    return f, errors


def _sync_protected(old, new):
    """Move an asset's name/IPs on or off the protected list. old/new: Asset or None."""
    p = protect.get()
    hosts, ips = list(p["hosts"]), list(p["ips"])
    if old is not None and old.protected:
        hosts = [h for h in hosts if h.lower() != old.name.lower()]
        ips = [i for i in ips if i not in old.ips]
    if new is not None and new.protected:
        if new.name.lower() not in (h.lower() for h in hosts):
            hosts.append(new.name)
        ips += [i for i in new.ips if i not in ips]
    if (hosts, ips) != (p["hosts"], p["ips"]):
        Setting.put(protect.KEY, {"ips": ips, "hosts": hosts, "accounts": p["accounts"]})


def save(fields, asset_id=None):
    """Create or update. Returns (asset, created). Keeps Host and the protected list in step."""
    old = Asset.objects.filter(pk=asset_id).first() if asset_id else Asset.objects.filter(name__iexact=fields["name"]).first()
    snapshot = None
    if old:
        snapshot = Asset(name=old.name, ips=list(old.ips), protected=old.protected)
        for k, v in fields.items():
            setattr(old, k, v)
        old.save()
        a, created = old, False
        if snapshot.name != a.name:
            Host.objects.filter(name=snapshot.name).update(name=a.name)
    else:
        a, created = Asset.objects.create(**fields), True
    Host.objects.get_or_create(name=a.name)
    _sync_protected(snapshot, a)
    return a, created


def delete(a):
    _sync_protected(a, None)
    Host.objects.filter(name=a.name, isolated=False).delete()  # an isolated host stays visible until released
    a.delete()


def _key(h):
    return re.sub(r"[\s_\-]", "", (h or "").strip().lower())


def import_csv(raw_bytes):
    """Returns (created, updated, problems[list of 'row N: ...'])."""
    text = raw_bytes.decode("utf-8-sig", "replace")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        return 0, 0, ["The file is empty"]
    head = [_key(h) for h in rows[0]]
    idx = {}
    for field, names in COLS.items():
        for i, h in enumerate(head):
            if h in names and field not in idx:
                idx[field] = i
    if "name" not in idx:
        return 0, 0, ["No name/hostname column found. The first row must hold column titles, e.g. name, ip, type, "
                      "owner, location, criticality (download the template)."]
    created = updated = 0
    problems = []
    for n, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        data = {f: (row[i] if i < len(row) else "") for f, i in idx.items()}
        fields, errors = clean(data)
        if errors:
            problems.append(f"row {n} ({data.get('name', '')[:30] or 'no name'}): " + "; ".join(errors))
            continue
        _, c = save(fields)
        created += c
        updated += not c
    return created, updated, problems


TEMPLATE_ROWS = [
    ["name", "ip", "type", "os", "owner", "location", "criticality", "protected", "notes"],
    ["db-core-01", "10.20.0.11", "database", "Ubuntu 22.04", "Tim Infrastruktur", "Ruang server lt.2", "critical", "yes", "Database utama"],
    ["fw-hq", "10.20.0.1", "firewall", "FortiOS 7.4", "Tim Jaringan", "Ruang server lt.2", "critical", "yes", ""],
    ["hr-laptop-17", "10.20.3.41", "laptop", "Windows 11", "HRD", "Kantor pusat", "medium", "no", ""],
]


def export_csv(qs):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(TEMPLATE_ROWS[0])
    for a in qs:
        w.writerow([a.name, " ".join(a.ips), a.kind, a.os, a.owner, a.location, a.criticality, "yes" if a.protected else "no", a.notes])
    return buf.getvalue()
