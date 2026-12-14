#!/usr/bin/env python3
"""WSL security intelligence reporter with automatic Ubuntu security-only APT patching."""
import argparse
import datetime as dt
import html
import json
import platform
import re
import shutil
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

UA = "WSL-Security-Manager/1.5"
APP_VERSION = "1.6.0"
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REPORT_DIR = SCRIPT_DIR
CACHE_DIR = Path.home() / ".cache" / "wsl-security-report"

# Word-boundary terms for CISA KEV filtering (avoids broad substrings like "gnu" or "linux")
RELEVANT_KEV_TERMS = (
    r"ubuntu", r"debian", r"kernel", r"openssl", r"openssh", r"curl", r"wget",
    r"git", r"python", r"pip", r"node(?:\.?js)?", r"npm", r"terraform",
    r"docker", r"systemd", r"sudo", r"glibc", r"tar", r"zstd", r"expat",
    r"dbus", r"rsyslog", r"cups", r"wsl",
)
KEV_RE = re.compile(r"\b(?:" + "|".join(RELEVANT_KEV_TERMS) + r")\b", re.I)

# Packages commonly installed via Ubuntu APT / system Python
SYSTEM_PIP_HINT_RE = re.compile(r"(?:ubuntu|debian|python-apt|cloud-init)", re.I)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def apt_inventory():
    rc_upd, _, err_upd = run(["sudo", "-n", "apt-get", "update"], 90)
    rc, out, _ = run(["apt-get", "-s", "upgrade"])
    upgrades = []
    for line in out.splitlines():
        m = re.match(r"Inst\s+(\S+)\s+\[([^\]]+)\]\s+\(([^ ]+)", line)
        if m:
            upgrades.append({"name": m.group(1), "installed": m.group(2), "candidate": m.group(3)})
    rc_sec, status, _ = run(["ubuntu-security-status"])
    if rc_sec != 0:
        rc_pro, pro_status, _ = run(["pro", "security-status"])
        status = pro_status if rc_pro == 0 else "ubuntu-security-status / pro security-status not available."
    note = "" if rc_upd == 0 else f"apt-get update skipped/failed ({err_upd or 'sudo password required'}); using cached lists."
    return upgrades, status, note


def security_candidates(upgrades=None):
    if upgrades is None:
        rc_u, sim_out, _ = run(["apt-get", "-s", "upgrade"])
        cand_map = {}
        if rc_u == 0:
            for line in sim_out.splitlines():
                m = re.match(r"Inst\s+(\S+)\s+\[([^\]]+)\]\s+\(([^ ]+)", line)
                if m:
                    cand_map[m.group(1)] = m.group(3)
    else:
        cand_map = {u["name"]: u["candidate"] for u in upgrades}

    if not cand_map:
        return []

    sec_pkgs = []
    rc_p, pol_out, _ = run(["apt-cache", "policy", *cand_map.keys()], 30)
    if rc_p == 0:
        current_pkg = None
        for line in pol_out.splitlines():
            pm = re.match(r"^(\S+):$", line)
            if pm:
                current_pkg = pm.group(1)
            elif current_pkg and current_pkg in cand_map:
                ver = re.escape(cand_map[current_pkg])
                if re.search(rf"\b{ver}\b", line) and (
                    "-security" in line or "UbuntuESM" in line or "esm.ubuntu.com" in line
                ):
                    if current_pkg not in sec_pkgs:
                        sec_pkgs.append(current_pkg)
    return sec_pkgs


def apply_security_patches(pkgs):
    if not pkgs:
        return {"attempted": False, "patched": [], "message": "No Ubuntu security upgrades found; no changes made."}
    cmd = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-y", "--only-upgrade", "install", *pkgs]
    rc, out, err = run(cmd, 300)
    if rc == 0:
        return {"attempted": True, "patched": pkgs, "message": f"Patched {len(pkgs)} security package(s): {', '.join(pkgs)}"}
    return {"attempted": True, "patched": [], "message": f"Patch command exited with {rc}: {err or out}"}


def package_inventory(skip_system_pip=False):
    packages = []
    if shutil.which("python3"):
        rc, out, _ = run(["python3", "-m", "pip", "list", "--format=json"], 45)
        if rc == 0:
            try:
                for p in json.loads(out):
                    name = p.get("name", "")
                    ver = p.get("version", "")
                    if not (name and ver):
                        continue
                    if skip_system_pip and (SYSTEM_PIP_HINT_RE.search(name) or SYSTEM_PIP_HINT_RE.search(ver)):
                        continue
                    packages.append({"ecosystem": "PyPI", "name": name, "version": ver})
            except Exception:
                pass
    if shutil.which("npm"):
        rc, out, _ = run(["npm", "list", "-g", "--depth=0", "--json"], 45)
        if rc in (0, 1):
            try:
                for n, v in json.loads(out).get("dependencies", {}).items():
                    if n and v.get("version"):
                        packages.append({"ecosystem": "npm", "name": n, "version": v["version"]})
            except Exception:
                pass
    return packages


def classify_osv_severity(vuln):
    for s in vuln.get("severity") or []:
        score_str = str(s.get("score", ""))
        m = re.search(r"(\d+\.\d+)", score_str)
        if m:
            val = float(m.group(1))
            if val >= 7.0:
                return "HIGH"
            if val >= 4.0:
                return "MEDIUM"
            return "LOW"
    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if db_sev in ("CRITICAL", "HIGH"):
        return "HIGH"
    if db_sev in ("MODERATE", "MEDIUM"):
        return "MEDIUM"
    if db_sev == "LOW":
        return "LOW"
    return "MEDIUM"


def extract_fixed_versions(vuln, pkg_name, ecosystem):
    fixed = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("name", "").lower() != pkg_name.lower() or pkg.get("ecosystem", "") != ecosystem:
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return fixed


def fetch_osv_detail(vuln_id, cache):
    if vuln_id in cache:
        return cache[vuln_id]
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    disk_file = CACHE_DIR / f"{re.sub(r'[^A-Za-z0-9._-]', '_', vuln_id)}.json"
    if disk_file.exists():
        try:
            data = json.loads(disk_file.read_text(encoding="utf-8"))
            cache[vuln_id] = data
            return data
        except Exception:
            pass
    try:
        raw = fetch(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vuln_id)}", timeout=15)
        data = json.loads(raw)
        cache[vuln_id] = data
        disk_file.write_text(json.dumps(data), encoding="utf-8")
        return data
    except Exception:
        return None


def tool_versions():
    checks = [
        ("Terraform", ["terraform", "version"]),
        ("Node.js", ["node", "--version"]),
        ("npm", ["npm", "--version"]),
        ("Python", ["python3", "--version"]),
    ]
    found = []
    for label, cmd in checks:
        if shutil.which(cmd[0]):
            _, out, err = run(cmd, 10)
            found.append({"name": label, "version": out or err or "version check failed"})
    return found


def osv_query(packages, enrich=True):
    findings, errors = [], []
    detail_cache = {}
    supported = [p for p in packages if p["ecosystem"] in ("PyPI", "npm") and p["name"] and p["version"]]
    for i in range(0, len(supported), 100):
        batch = supported[i:i + 100]
        payload = {
            "queries": [
                {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
                for p in batch
            ]
        }
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read())
            for pkg, result in zip(batch, data.get("results", [])):
                for stub in result.get("vulns", []):
                    vid = stub.get("id", "")
                    full = fetch_osv_detail(vid, detail_cache) if (enrich and vid) else None
                    v = full or stub
                    sev = classify_osv_severity(v)
                    first_line = v.get("details", "").splitlines()[0] if v.get("details") else ""
                    summary = (v.get("summary") or first_line or "").strip()
                    fixed_vers = extract_fixed_versions(v, pkg["name"], pkg["ecosystem"])
                    if fixed_vers:
                        fixed_note = f" [fix: {', '.join(fixed_vers[:3])}]"
                        summary = (summary + fixed_note) if summary else f"Fixed in {', '.join(fixed_vers[:3])}"
                    findings.append({
                        "ecosystem": pkg["ecosystem"],
                        "package": pkg["name"],
                        "version": pkg["version"],
                        "severity": sev,
                        "id": vid,
                        "aliases": ", ".join(v.get("aliases", [])),
                        "summary": summary[:200],
                        "url": "https://osv.dev/vulnerability/" + vid,
                    })
        except Exception as e:
            errors.append("OSV query failed: " + str(e))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["package"].lower()))
    return findings, errors, len(supported)


def feeds():
    usn, kev, errors = [], [], []
    try:
        root = ET.fromstring(fetch("https://ubuntu.com/security/notices/rss.xml"))
        for item in root.findall(".//item")[:15]:
            usn.append({"title": item.findtext("title", ""), "link": item.findtext("link", ""), "date": item.findtext("pubDate", "")})
    except Exception as e:
        errors.append("Ubuntu USN feed unavailable: " + str(e))
    try:
        data = json.loads(fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
        for v in reversed(data.get("vulnerabilities", [])):
            vendor = v.get("vendorProject", "")
            product = v.get("product", "")
            desc = v.get("shortDescription", "")
            haystack = f"{vendor} {product} {desc}"
            if KEV_RE.search(haystack):
                cve = v.get("cveID", "")
                kev.append({
                    "cve": cve,
                    "vendor": vendor,
                    "product": product,
                    "date": v.get("dateAdded", ""),
                    "url": "https://nvd.nist.gov/vuln/detail/" + cve,
                })
                if len(kev) >= 25:
                    break
    except Exception as e:
        errors.append("CISA KEV feed unavailable: " + str(e))
    return usn, kev, errors


def esc(x):
    return html.escape(str(x or ""))


def badge(level):
    cls = {
        "HIGH": "bg-high",
        "MEDIUM": "bg-med",
        "LOW": "bg-low",
        "OK": "bg-ok",
    }.get(level, "bg-info")
    return f"<span class='badge {cls}'>{esc(level)}</span>"


def table(headers, rows, row_classes=None):
    if not rows:
        return "<p class='muted'>No relevant items found.</p>"
    head = "".join("<th>" + esc(h) + "</th>" for h in headers)
    body_parts = []
    for idx, row in enumerate(rows):
        rcls = f" class='{esc(row_classes[idx])}'" if row_classes and idx < len(row_classes) and row_classes[idx] else ""
        body_parts.append(f"<tr{rcls}>" + "".join("<td>" + c + "</td>" for c in row) + "</tr>")
    return "<div class='scroll'><table><thead><tr>" + head + "</tr></thead><tbody>" + "".join(body_parts) + "</tbody></table></div>"


def make_html(r):
    patch_info = r["patch"]
    sec_set = set(r.get("sec_candidates", []))
    patched_set = set(patch_info.get("patched", []))

    high_osv = sum(1 for x in r["osv"] if x["severity"] == "HIGH")
    med_osv = sum(1 for x in r["osv"] if x["severity"] == "MEDIUM")

    if patched_set:
        action_banner = ("bg-ok", "Action Completed", f"Patched {len(patched_set)} Ubuntu security package(s) automatically.")
    elif sec_set:
        action_banner = ("bg-high", "Action Needed", f"{len(sec_set)} Ubuntu security package(s) still require patching.")
    elif r["apt"]:
        action_banner = ("bg-med", "Optional Upgrade", f"0 security patches needed right now. {len(r['apt'])} non-security APT upgrades are available if you want newer versions.")
    else:
        action_banner = ("bg-ok", "Up to Date", "No Ubuntu security updates or pending APT upgrades found.")

    cards = f"""<div class="cards">
    <div class="card {'bg-high' if sec_set else 'bg-ok'}"><b>{len(sec_set)}</b><span>Security APT updates needed</span></div>
    <div class="card {'bg-med' if r['apt'] else 'bg-ok'}"><b>{len(r['apt'])}</b><span>Total APT upgrade candidates</span></div>
    <div class="card {'bg-high' if high_osv else ('bg-med' if med_osv else 'bg-ok')}"><b>{high_osv} High / {med_osv} Med</b><span>OSV package advisories ({len(r['osv'])} total)</span></div>
    <div class="card bg-info"><b>{len(r['kev'])}</b><span>Ubuntu/Linux CISA KEV matches</span></div>
    <div class="card bg-info"><b>{len(r['usn'])}</b><span>Recent Ubuntu USNs</span></div></div>"""

    apt_rows = []
    apt_classes = []
    for x in r["apt"]:
        name = x["name"]
        if name in patched_set:
            status = badge("OK") + " Patched"
            apt_classes.append("row-ok")
        elif name in sec_set:
            status = badge("HIGH") + " Security update"
            apt_classes.append("row-high")
        else:
            status = badge("MEDIUM") + " Optional upgrade"
            apt_classes.append("row-med")
        apt_rows.append([status, esc(name), esc(x["installed"]), esc(x["candidate"])])

    apt_html = table(["Action / Priority", "Package", "Installed", "Candidate"], apt_rows, apt_classes)

    osv_rows = []
    osv_classes = []
    for x in r["osv"]:
        sev = x["severity"]
        osv_classes.append("row-high" if sev == "HIGH" else ("row-med" if sev == "MEDIUM" else "row-low"))
        osv_rows.append([
            badge(sev),
            esc(x["ecosystem"]),
            esc(x["package"]),
            esc(x["version"]),
            esc(x["id"] + (" (" + x["aliases"] + ")" if x["aliases"] else "")),
            esc(x["summary"]),
            '<a href="' + esc(x["url"]) + '" target="_blank" rel="noopener">OSV</a>',
        ])
    osv_html = table(
        ["Severity", "Ecosystem", "Package", "Version", "Advisory", "Summary", "Ref"],
        osv_rows,
        osv_classes,
    )

    usn_html = table(
        ["Ubuntu notice", "Published", "Link"],
        [[esc(x["title"]), esc(x["date"]), '<a href="' + esc(x["link"]) + '" target="_blank" rel="noopener">Notice</a>'] for x in r["usn"]],
    )
    kev_html = table(
        ["CVE", "Vendor / product", "Date added", "Reference"],
        [[esc(x["cve"]), esc(x["vendor"] + " / " + x["product"]), esc(x["date"]),
          '<a href="' + esc(x["url"]) + '" target="_blank" rel="noopener">NVD</a>'] for x in r["kev"]],
    )
    tools_html = table(["Tool", "Detected version"], [[esc(x["name"]), esc(x["version"])] for x in r["tools"]])
    errors_html = "".join("<li>" + esc(e) + "</li>" for e in r["errors"]) or "<li>None reported.</li>"

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0b1220">
<title>WSL Security Update Dashboard</title><style>
:root{{
  --bg:#07111f;--bg-soft:#0f172a;--panel:rgba(15,23,42,.82);--panel-strong:#111827;--line:rgba(148,163,184,.18);--text:#e5eefc;--muted:#9bb0c9;--primary:#7dd3fc;--primary-2:#8b5cf6;--success:#34d399;--warning:#fbbf24;--danger:#f87171;--info:#60a5fa;--shadow:0 22px 60px rgba(2,6,23,.45)
}}
*{{box-sizing:border-box}}html{{scroll-behavior:smooth}}body{{margin:0;font:15px/1.55 Inter,Segoe UI,sans-serif;background:radial-gradient(circle at top left,#162236 0,#0a1220 30%,#07111f 100%);color:var(--text)}}
main{{max-width:1220px;margin:32px auto;padding:0 18px 40px}}
header,.panel{{background:linear-gradient(180deg,rgba(15,23,42,.95),rgba(15,23,42,.82));border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow)}}
header{{padding:28px 28px 22px;margin-bottom:18px;overflow:hidden;position:relative}}
header::before{{content:"";position:absolute;inset:0;background:linear-gradient(135deg,rgba(125,211,252,.14),transparent 42%,rgba(139,92,246,.14));pointer-events:none}}
header>*{{position:relative;z-index:1}}
.page-kicker{{display:inline-flex;align-items:center;gap:8px;padding:6px 10px;border-radius:999px;background:rgba(125,211,252,.12);border:1px solid rgba(125,211,252,.25);color:var(--primary);font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase}}
.page-title{{margin:16px 0 8px;font-size:clamp(2rem,3vw,2.8rem);line-height:1.1;letter-spacing:-.04em}}.subtitle{{color:var(--muted);font-size:15px;margin:0 0 18px}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-top:18px}}
.meta-chip{{background:rgba(148,163,184,.06);border:1px solid var(--line);border-radius:12px;padding:10px 12px}}.meta-chip strong{{display:block;color:#f8fbff;font-size:12px;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px}}.meta-chip span{{color:var(--muted);font-size:14px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin:20px 0 10px}}
.card{{border:1px solid var(--line);border-radius:14px;padding:18px;background:rgba(15,23,42,.72)}}.card b{{display:block;font-size:2rem;line-height:1.1;margin-bottom:6px;color:#f8fbff}}.card span{{color:var(--muted);font-size:13px}}
.card.bg-high{{background:linear-gradient(180deg,rgba(127,29,29,.22),rgba(15,23,42,.8));border-color:rgba(248,113,113,.35)}}
.card.bg-med{{background:linear-gradient(180deg,rgba(120,53,15,.2),rgba(15,23,42,.8));border-color:rgba(251,191,36,.35)}}
.card.bg-low{{background:linear-gradient(180deg,rgba(20,83,45,.22),rgba(15,23,42,.8));border-color:rgba(52,211,153,.35)}}
.card.bg-ok{{background:linear-gradient(180deg,rgba(6,78,59,.22),rgba(15,23,42,.8));border-color:rgba(52,211,153,.3)}}
.card.bg-info{{background:linear-gradient(180deg,rgba(30,64,175,.22),rgba(15,23,42,.8));border-color:rgba(96,165,250,.35)}}
.banner{{border-radius:12px;padding:14px 16px;margin-top:18px;border-left:5px solid #fff;display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-size:14px}}
.banner.bg-high{{background:rgba(127,29,29,.18);border-left-color:var(--danger);color:#fee2e2}}.banner.bg-med{{background:rgba(120,53,15,.18);border-left-color:var(--warning);color:#fef3c7}}.banner.bg-ok{{background:rgba(6,78,59,.18);border-left-color:var(--success);color:#d1fae5}}
.banner b{{color:#fff}}
.panel{{padding:22px 24px;margin-bottom:18px}}h2{{margin:0 0 14px;font-size:1.1rem;letter-spacing:-.02em;color:#f8fbff}}.muted{{color:var(--muted)}}
.scroll{{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:rgba(15,23,42,.52)}}
table{{width:100%;border-collapse:collapse;font-size:13px;min-width:700px}}th,td{{padding:11px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}th{{background:rgba(148,163,184,.06);color:#f8fbff;font-weight:700;font-size:12px;letter-spacing:.08em;text-transform:uppercase}}td{{color:var(--text)}}
tr.row-high td{{background:rgba(127,29,29,.12)}}tr.row-med td{{background:rgba(120,53,15,.12)}}tr.row-low td{{background:rgba(20,83,45,.12)}}tr.row-ok td{{background:rgba(6,78,59,.12)}}
pre{{margin:0;background:rgba(2,6,23,.72);border:1px solid var(--line);border-radius:12px;padding:16px;overflow:auto;color:#dbeafe;font-size:12px;white-space:pre-wrap;word-break:break-word}}ul{{margin:0;padding-left:18px;color:var(--text)}}li+li{{margin-top:8px}}a{{color:var(--primary)}}a:hover{{color:#dbeafe}}
.badge{{display:inline-block;padding:3px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.06em;border:1px solid rgba(255,255,255,.12)}}
.badge.bg-high{{background:#dc2626;color:#fff}}.badge.bg-med{{background:#d97706;color:#fff}}.badge.bg-low{{background:#16a34a;color:#fff}}.badge.bg-ok{{background:#15803d;color:#fff}}.badge.bg-info{{background:#2563eb;color:#fff}}
@media (max-width: 720px){{header,.panel{{padding:18px 16px}}.page-title{{font-size:1.8rem}}.banner{{flex-direction:column;align-items:flex-start}}}}
</style></head><body><main><header>
<div class="page-kicker">WSL Security Update</div>
<h1 class="page-title">WSL Security &amp; Patch Intelligence</h1>
<p class="subtitle">Generated {esc(r['generated'])} · Mode: {esc(r['mode'])}</p>
<div class="meta-grid">
  <div class="meta-chip"><strong>System</strong><span>{esc(r['os'])}</span></div>
  <div class="meta-chip"><strong>Kernel</strong><span>{esc(r['kernel'])}</span></div>
  <div class="meta-chip"><strong>Hostname</strong><span>{esc(r['hostname'])}</span></div>
</div>
{cards}
<div class="banner {action_banner[0]}"><b>{esc(action_banner[1])}:</b> {esc(action_banner[2])} <span class="muted">({esc(patch_info['message'])})</span></div>
</header>
<section class="panel"><h2>APT Upgrade Candidates (Ubuntu Packages)</h2>{apt_html}</section>
<section class="panel"><h2>OSV Advisories: Global Python / npm Packages</h2>{osv_html}<p class="muted">Queried {r['osv_queried']} installed package versions.</p></section>
<section class="panel"><h2>Ubuntu/Linux-Relevant CISA KEV Entries</h2>{kev_html}</section>
<section class="panel"><h2>Ubuntu Security Notices (USN)</h2>{usn_html}</section>
<section class="panel"><h2>Detected Developer Tools</h2>{tools_html}</section>
<section class="panel"><h2>Ubuntu Security Status</h2><pre>{esc(r['security_status'])}</pre></section>
<section class="panel"><h2>Collection Errors / Limitations</h2><ul>{errors_html}</ul></section>
</main></body></html>"""


def main():
    parser = argparse.ArgumentParser(description="WSL vulnerability report and automatic security patcher")
    parser.add_argument("--out", default="", help="Custom output HTML file path")
    parser.add_argument("--no-patch", action="store_true", help="Skip automatic security patching (report only)")
    parser.add_argument("--skip-system-pip", action="store_true", help="Exclude system/APT-owned Python packages from OSV query")
    parser.add_argument("--no-osv-enrich", action="store_true", help="Skip fetching full OSV vulnerability details")
    args = parser.parse_args()

    generated = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    release = Path("/etc/os-release").read_text(errors="replace") if Path("/etc/os-release").exists() else ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', release, re.M)
    osname = m.group(1) if m else platform.platform()

    apt, security_status, apt_note = apt_inventory()
    sec_pkgs = security_candidates(apt)
    findings, osv_errors, queried = osv_query(
        package_inventory(skip_system_pip=args.skip_system_pip),
        enrich=not args.no_osv_enrich,
    )
    usn, kev, feed_errors = feeds()

    errors = osv_errors + feed_errors
    if apt_note:
        errors.append(apt_note)

    if not args.no_patch:
        patch_res = apply_security_patches(sec_pkgs)
        mode = "Auto-patch security updates + HTML report"
    else:
        patch_res = {"attempted": False, "patched": [], "message": "Patching skipped (--no-patch passed); no changes made."}
        mode = "Report-only (--no-patch) + HTML report"

    report = {
        "generated": generated, "mode": mode, "os": osname, "kernel": platform.release(), "hostname": platform.node(),
        "apt": apt, "sec_candidates": sec_pkgs, "security_status": security_status,
        "osv": findings, "osv_queried": queried, "usn": usn, "kev": kev,
        "tools": tool_versions(), "patch": patch_res, "errors": errors,
    }
    filename = "wsl-security-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S") + ".html"
    output = Path(args.out) if args.out else DEFAULT_REPORT_DIR / filename
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(make_html(report), encoding="utf-8")
    print(patch_res["message"])
    print("HTML report:", output)


if __name__ == "__main__":
    main()
