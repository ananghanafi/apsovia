"""Vulnerability findings from real sources: a form for one finding, and import of scanner reports.

Supported files:
  * OpenVAS / Greenbone CSV report (columns IP, Hostname, CVSS, Severity, NVT Name, CVEs)
  * Nessus / Tenable CSV export (columns CVE, Host, CVSS v3.0 Base Score or CVSS v2.0 Base Score, Risk, Name)
  * Trivy JSON (trivy image|fs|rootfs --format json)
  * Any CSV with the columns cve, component, cvss, asset (or host / ip), kev (optional)

A finding is one CVE on one asset. Host names and IPs in a report are matched to the Assets inventory so the
finding carries the asset's registered name. Importing a later report of the same hosts reopens findings that
were marked Patched but are still there, and marks Patched the scanner findings that are gone.
"""
import csv
import io
import json
import re

from django.utils import timezone

from soc.models import Asset, ScanRun, Vulnerability

ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._:-]{2,31}$")
CVE_FIND = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
SEV_CVSS = {"critical": 9.0, "high": 7.5, "medium": 5.0, "moderate": 5.0, "low": 2.0, "log": 0.0, "none": 0.0, "info": 0.0}
YES = {"1", "yes", "y", "true", "ya", "iya", "x"}
MAX_BYTES = 5_000_000

COLS = {
    "cve": ["cve", "cves", "cveid", "vulnerabilityid", "id"],
    "component": ["component", "komponen", "software", "package", "pkgname", "nvtname", "name", "pluginname", "title", "judul"],
    "cvss": ["cvss", "cvssv30basescore", "cvssv3basescore", "cvssv31basescore", "cvssv20basescore", "cvssscore", "score", "skor"],
    "severity": ["severity", "risk", "risiko", "tingkat"],
    "asset": ["asset", "aset", "host", "hostname", "ip", "ipaddress", "target", "device", "perangkat"],
    "kev": ["kev", "exploited", "knownexploited", "activelyexploited"],
}


def _key(h):
    return re.sub(r"[^a-z0-9]", "", (h or "").lower())


def asset_index():
    """lower-case host name or IP -> registered asset name."""
    idx = {}
    for a in Asset.objects.all():
        idx[a.name.lower()] = a.name
        for ip in a.ips:
            idx[ip] = a.name
    return idx


def resolve(host, idx):
    h = (host or "").strip()
    return idx.get(h.lower(), h[:64]), h.lower() in idx


def to_cvss(v, sev=""):
    try:
        x = float(str(v).strip().replace(",", "."))
        if 0 <= x <= 10:
            return round(x, 1)
    except ValueError:
        pass
    return SEV_CVSS.get((sev or "").strip().lower())


def clean(d, idx=None):
    """One finding from the form. Returns (fields, errors)."""
    errors = []
    cve = (d.get("cve") or "").strip().upper()
    if not ID_RE.match(cve):
        errors.append("CVE / ID must look like CVE-2024-3400 (letters, digits and dashes, up to 32 characters)")
    comp = (d.get("component") or "").strip()[:128]
    if not comp:
        errors.append("Component is required, for example 'OpenSSH 8.9'")
    cvss = to_cvss(d.get("cvss"))
    if cvss is None:
        errors.append("CVSS must be a number from 0 to 10")
    asset = (d.get("asset") or "").strip()
    if not asset:
        errors.append("Choose the asset")
    elif idx is not None and asset.lower() not in idx:
        errors.append(f"'{asset[:40]}' is not in Assets: add it there first")
    else:
        asset = (idx or {}).get(asset.lower(), asset)[:64]
    kev = str(d.get("kev", "")).strip().lower() in YES
    return dict(cve=cve, component=comp, cvss=cvss, asset=asset, kev=kev), errors


# ------------------------------------------------------------------ parsers -> list of dicts + problems
def _parse_json(data):
    rows, problems = [], []
    doc = json.loads(data.decode("utf-8-sig"))
    if not isinstance(doc, dict) or "Results" not in doc:
        raise ValueError("JSON is not a Trivy report (no 'Results')")
    host = str(doc.get("ArtifactName") or "")
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            score = None
            for src in (v.get("CVSS") or {}).values():
                score = src.get("V3Score") or src.get("V2Score") or score
                if score:
                    break
            rows.append(dict(cve=v.get("VulnerabilityID", ""), component=f"{v.get('PkgName', '')} {v.get('InstalledVersion', '')}".strip(),
                             cvss=to_cvss(score, v.get("Severity")) if score else to_cvss(None, v.get("Severity")),
                             host=host, kev=False))
    return "Trivy", rows, problems


def _parse_csv(data):
    text = data.decode("utf-8-sig", errors="replace")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rd = csv.reader(io.StringIO(text), dialect)
    head = next(rd, None)
    if not head:
        raise ValueError("The file is empty")
    keys = [_key(h) for h in head]
    tool = "Nessus" if "pluginid" in keys else "OpenVAS" if "nvtname" in keys or "nvtoid" in keys else "CSV"
    col = {}
    for f, names in COLS.items():
        for n in names:  # first alias that exists wins, so CVSS v3 is preferred over v2
            if n in keys:
                col[f] = keys.index(n)
                break
    if tool == "OpenVAS" and "hostname" in keys and "ip" in keys:
        col["asset"], col["asset2"] = keys.index("hostname"), keys.index("ip")
    if "cve" not in col or "asset" not in col:
        raise ValueError("Columns not recognised: the file needs a CVE column and a host / asset / IP column")
    rows, problems = [], []
    for ln, r in enumerate(rd, start=2):
        if not any(c.strip() for c in r):
            continue
        g = lambda f: r[col[f]].strip() if f in col and col[f] < len(r) else ""  # noqa: E731
        ids = CVE_FIND.findall(g("cve")) or ([g("cve")] if g("cve") and tool == "CSV" else [])
        if not ids:
            continue  # scanner checks without a CVE (configuration notes, open ports) are not findings here
        host = g("asset") or g("asset2")
        cvss = to_cvss(g("cvss"), g("severity"))
        if cvss is None:
            problems.append(f"Row {ln}: no CVSS score or severity")
            continue
        for cid in ids:
            rows.append(dict(cve=cid, component=g("component") or "—", cvss=cvss, host=host, kev=g("kev").lower() in YES))
    return tool, rows, problems


def import_file(data, fname):
    """Parse a scanner report and upsert the findings. Returns a summary dict (for the page and the audit log)."""
    if len(data) > MAX_BYTES:
        return {"err": "The file is larger than 5 MB: export one report per network segment."}
    try:
        tool, rows, problems = _parse_json(data) if fname.lower().endswith(".json") else _parse_csv(data)
    except (ValueError, UnicodeDecodeError) as e:
        return {"err": str(e)[:200]}
    idx = asset_index()
    now = timezone.now()
    seen, hosts, unknown = set(), set(), set()
    new = reopened = updated = 0
    for r in rows:
        f, errs = clean(dict(cve=r["cve"], component=r["component"], cvss=r["cvss"], asset=r["host"], kev="1" if r["kev"] else ""))
        if errs:
            problems.append(f"{r['cve'] or '(no id)'} on {r['host'] or '(no host)'}: {errs[0]}")
            continue
        name, known = resolve(r["host"], idx)
        f["asset"] = name
        hosts.add(name)
        if not known:
            unknown.add(name)
        if (f["cve"], name) in seen:
            continue
        seen.add((f["cve"], name))
        v = Vulnerability.objects.filter(cve=f["cve"], asset=name).first()
        if v is None:
            Vulnerability.objects.create(cve=f["cve"], component=f["component"][:128], cvss=f["cvss"], asset=name, kev=f["kev"],
                                         status=0, found_at=now, source=tool)
            new += 1
            continue
        if v.status == 2:
            v.status, v.patched_at = 0, None
            reopened += 1
        else:
            updated += 1
        v.cvss, v.component, v.kev = f["cvss"], f["component"][:128], v.kev or f["kev"]
        v.source = v.source or tool
        v.save()
    # findings a scanner reported earlier on these hosts that this report no longer contains are fixed
    resolved = 0
    for v in Vulnerability.objects.filter(asset__in=hosts, status__lt=2).exclude(source__in=["", "manual"]):
        if (v.cve, v.asset) not in seen:
            v.status, v.patched_at = 2, now
            v.save()
            resolved += 1
    ScanRun.objects.create(t=now, found=new, duration="imported", coverage=len(hosts), source=f"{tool} · {fname}"[:80])
    return dict(tool=tool, file=fname[:80], new=new, reopened=reopened, updated=updated, resolved=resolved,
                hosts=len(hosts), unknown=sorted(unknown)[:20], p=problems[:30], more=max(0, len(problems) - 30))
