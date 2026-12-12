#!/usr/bin/env python3
"""WSL security intelligence reporter with automatic Ubuntu security-only APT patching."""
import argparse, datetime as dt, html, json, platform, re, shutil, subprocess, urllib.request, xml.etree.ElementTree as ET
from pathlib import Path

UA = "WSL-Security-Manager/1.4"
DEFAULT_REPORT_DIR = Path("/mnt/c/Users/ArtanV/Desktop")

# Keywords used to keep CISA KEV relevant to Ubuntu / WSL / Linux / dev tools instead of dumping unrelated vendors
RELEVANT_KEV_TERMS = (
    "ubuntu", "linux", "kernel", "debian", "openssl", "openssh", "curl", "wget",
    "git", "python", "pip", "node", "npm", "terraform", "docker", "systemd",
    "sudo", "glibc", "gnu", "tar", "zstd", "expat", "dbus", "rsyslog", "cups",
)

def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=20) as r:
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
    cmd = ["sudo", "-n", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-y", "--only-upgrade", "install", *pkgs]
    rc, out, err = run(cmd, 300)
    if rc == 0:
        return {"attempted": True, "patched": pkgs, "message": f"Patched {len(pkgs)} security package(s): {', '.join(pkgs)}"}
    return {"attempted": True, "patched": [], "message": f"Patch command exited with {rc}: {err or out}"}

def package_inventory():
    packages = []
    if shutil.which("python3"):
        rc, out, _ = run(["python3", "-m", "pip", "list", "--format=json"], 45)
        if rc == 0:
            try:
                packages += [{"ecosystem": "PyPI", "name": p["name"], "version": p["version"]} for p in json.loads(out)]
            except Exception:
                pass
    if shutil.which("npm"):
        rc, out, _ = run(["npm", "list", "-g", "--depth=0", "--json"], 45)
        if rc in (0, 1):
            try:
                packages += [{"ecosystem": "npm", "name": n, "version": v.get("version", "")}
                             for n, v in json.loads(out).get("dependencies", {}).items()]
            except Exception:
                pass
    return packages

def classify_osv_severity(vuln):
    sev_list = vuln.get("severity") or []
    for s in sev_list:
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
    if db_sev == "MODERATE" or db_sev == "MEDIUM":
        return "MEDIUM"
    if db_sev == "LOW":
        return "LOW"
    return "MEDIUM"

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

def osv_query(packages):
    findings, errors = [], []
    supported = [p for p in packages if p["ecosystem"] in ("PyPI", "npm") and p["name"] and p["version"]]
    for i in range(0, len(supported), 100):
        batch = supported[i:i+100]
        payload = {"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in batch]}
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.loads(r.read())
            for pkg, result in zip(batch, data.get("results", [])):
                for v in result.get("vulns", []):
                    sev = classify_osv_severity(v)
                    summary = v.get("summary") or v.get("details", "").splitlines()[0] if v.get("details") else ""
                    findings.append({
                        "ecosystem": pkg["ecosystem"],
                        "package": pkg["name"],
                        "version": pkg["version"],
                        "severity": sev,
                        "id": v.get("id", ""),
                        "aliases": ", ".join(v.get("aliases", [])),
                        "summary": summary[:180],
                        "url": "https://osv.dev/vulnerability/" + v.get("id", ""),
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
            haystack = f"{vendor} {product} {desc}".lower()
            if any(term in haystack for term in RELEVANT_KEV_TERMS):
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

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WSL Security Report</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f4f6fa;color:#172033;font:15px/1.5 system-ui,Segoe UI,sans-serif}}
main{{max-width:1180px;margin:30px auto;padding:0 18px}}
header,.panel{{background:white;border:1px solid #e4e8ef;border-radius:14px;padding:22px;margin-bottom:16px}}
h1{{margin:0 0 6px;font-size:26px}}h2{{font-size:19px;margin:0 0 14px}}.muted{{color:#667085}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0}}
.card{{border:1px solid #e4e8ef;border-radius:12px;padding:16px}}
.card b{{display:block;font-size:24px;margin-bottom:4px}}
.card span{{font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{padding:9px 10px;text-align:left;border-bottom:1px solid #e4e8ef;vertical-align:top}}
th{{background:#f8f9fc}}.scroll{{overflow-x:auto}}a{{color:#1d4ed8}}
.banner{{border-radius:8px;padding:12px 15px;margin-top:12px;border-left:5px solid}}

/* Color coding by status / risk */
.bg-high, tr.row-high td{{background:#fee2e2;color:#7f1d1d;border-color:#fca5a5}}
.bg-med,  tr.row-med td {{background:#fef3c7;color:#78350f;border-color:#fcd34d}}
.bg-low,  tr.row-low td {{background:#f0fdf4;color:#14532d;border-color:#bbf7d0}}
.bg-ok,   tr.row-ok td  {{background:#dcfce7;color:#14532d;border-color:#86efac}}
.bg-info{{background:#eff6ff;color:#1e3a8a;border-color:#bfdbfe}}

.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.02em;border:1px solid rgba(0,0,0,.12)}}
.badge.bg-high{{background:#dc2626;color:#fff}}
.badge.bg-med{{background:#d97706;color:#fff}}
.badge.bg-low{{background:#16a34a;color:#fff}}
.badge.bg-ok{{background:#15803d;color:#fff}}
.badge.bg-info{{background:#2563eb;color:#fff}}
</style></head><body><main><header><h1>WSL Security &amp; Patch Intelligence</h1>
<div class="muted">Generated {esc(r['generated'])} · Mode: {esc(r['mode'])}</div>
<p><b>System:</b> {esc(r['os'])} · <b>Kernel:</b> {esc(r['kernel'])} · <b>Hostname:</b> {esc(r['hostname'])}</p>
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
    args = parser.parse_args()

    generated = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    release = Path("/etc/os-release").read_text(errors="replace") if Path("/etc/os-release").exists() else ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', release, re.M)
    osname = m.group(1) if m else platform.platform()

    apt, security_status, apt_note = apt_inventory()
    sec_pkgs = security_candidates(apt)
    findings, osv_errors, queried = osv_query(package_inventory())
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
