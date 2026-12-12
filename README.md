# 🛡️ WSL Security Report

<p align="center">
  <img src="./WSL_Security_Report.png" alt="WSL Security Report Dashboard" width="100%">
</p>

<h3 align="center">Ubuntu Security Intelligence & Automated Patching for WSL</h3>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Ubuntu%20on%20WSL-E95420?style=for-the-badge&logo=ubuntu&logoColor=white" alt="Ubuntu WSL">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Security-APT%20%7C%20OSV%20%7C%20CISA-2EA44F?style=for-the-badge&logo=linux&logoColor=white" alt="Security">
  <img src="https://img.shields.io/badge/Dependencies-Standard%20Library-blue?style=for-the-badge" alt="Standard Library">
</p>

---

## 🔎 Overview

**WSL Security Report** is a lightweight security-intelligence and patch-management toolkit designed for Ubuntu running under Windows Subsystem for Linux (WSL).

It generates a self-contained, color-coded HTML security dashboard, monitors vulnerabilities in globally installed development packages, tracks Ubuntu Security Notices and CISA Known Exploited Vulnerabilities, and can automatically apply **Ubuntu security-only APT updates**.

The goal is to provide a clear overview of your WSL security posture while keeping routine security maintenance simple and manageable.

## ✨ Key Features

| Feature | Description |
|:---|:---|
| 🛡️ **APT Security Inventory** | Simulates APT upgrades and identifies security and Ubuntu ESM update candidates. |
| 🔧 **Automatic Security Patching** | Installs only identified security updates using `apt-get --only-upgrade install`. |
| 🔍 **OSV.dev Vulnerability Scan** | Checks globally installed Python and npm packages against the OSV vulnerability database. |
| 🚨 **CISA KEV Monitoring** | Retrieves relevant Known Exploited Vulnerabilities affecting Linux, Ubuntu and development tools. |
| 📢 **Ubuntu Security Notices** | Collects the 15 most recent Ubuntu Security Notices (USNs). |
| 💻 **Environment Detection** | Reports Ubuntu, kernel, hostname, Terraform, Node.js, npm and Python versions. |
| 📊 **HTML Security Dashboard** | Generates a self-contained report with color-coded status cards and sortable severity tables. |
| ⚠️ **Error Reporting** | Displays collection errors and limitations directly in the generated report. |
| 🔄 **System Maintenance** | Provides a separate maintenance script for APT upgrades, cleanup and curated pip package updates. |

## 📁 Project Structure

```text
WSL-SEC-Report/
│
├── wsl-security-report.sh   # Python 3 security reporting & patching tool
├── update.sh               # Bash system maintenance script
├── WSL_Security_Report.png # Dashboard preview
│
└── wsl-security-*.html     # Generated security reports
```

## ⚙️ Requirements

| Requirement | Details |
|:---|:---|
| Operating System | Ubuntu running under WSL |
| Tested Environment | Ubuntu 24.04 LTS |
| Python | Python 3.8 or newer |
| Dependencies | Python standard library only |
| Permissions | `sudo` access |
| Internet | Access to OSV.dev, Ubuntu and CISA |
| Optional Tools | npm, Terraform, `ubuntu-security-status` or Ubuntu Pro |

### 🌐 External Data Sources

- [OSV.dev](https://osv.dev/) — Open Source Vulnerability database.
- [Ubuntu Security Notices](https://ubuntu.com/security/notices) — Official Ubuntu security advisories.
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — Catalog of actively exploited vulnerabilities.

### 🔐 Sudo Requirements

For unattended execution, passwordless sudo access for APT operations is required because the reporting script uses `sudo -n`.

Without passwordless sudo:

- APT update operations are skipped.
- Cached package lists are used where available.
- Automatic patching fails gracefully.

## 🚀 Installation & Usage

### 1. Make Scripts Executable

```bash
chmod +x wsl-security-report.sh update.sh
```

### 2. Generate Report & Apply Security Updates

```bash
./wsl-security-report.sh
```

This runs the security assessment and attempts to apply eligible Ubuntu security updates.

### 3. Generate Report Without Modifying the System

```bash
./wsl-security-report.sh --no-patch
```

<kbd>Recommended for initial testing</kbd>

This option performs the security assessment without automatically installing updates.

### 4. Specify a Custom Report Location

```bash
./wsl-security-report.sh --out ~/reports/security.html
```

## 🧰 Command-Line Options

| Option | Description |
|:---|:---|
| `--out PATH` | Specify the output path for the HTML report. |
| `--no-patch` | Generate the report without applying security updates. |

### 📍 Default Report Location

By default, reports are saved to:

```text
/mnt/c/Users/ArtanV/Desktop/
```

Generated filenames follow this format:

```text
wsl-security-YYYYMMDD-HHMMSS.html
```

To change the default location, modify `DEFAULT_REPORT_DIR` inside `wsl-security-report.sh`.

## 🔄 Full System Maintenance

The project also includes a separate Bash maintenance script:

```bash
./update.sh
```

Unlike the security-report script, `update.sh` performs a broader system maintenance operation.

### Maintenance Operations

| Step | Operation |
|:---:|:---|
| 1️⃣ | Detects and terminates processes holding APT/dpkg locks, then runs `dpkg --configure -a`. |
| 2️⃣ | Moves a disabled Google Cloud SDK APT source file out of `sources.list.d`. |
| 3️⃣ | Places Terraform on APT hold to prevent automatic upgrades. |
| 4️⃣ | Runs `apt-get update`, a non-interactive full package upgrade and `autoremove`. |
| 5️⃣ | Backs up user-installed pip packages and upgrades a curated list of packages not managed by Ubuntu. |
| 6️⃣ | Applies version constraints to `redis`, `python-dateutil` and `pytest`. |
| 7️⃣ | Displays held packages and the installed Terraform version. |

The pip backup is stored in:

```text
~/pip-user-backup-<timestamp>.txt
```

**Recommended workflow:** Run the maintenance script first, then execute the security-report script again to verify the resulting security status.

## 📊 HTML Security Dashboard

The generated HTML report is organized into eight main sections.

| Section | Information |
|:---|:---|
| 🟢 **1. Security Summary** | Action Completed, Action Needed, Optional Upgrade or Up to Date. |
| 📦 **2. APT Upgrade Candidates** | Available package upgrades and identified security updates. |
| 🔍 **3. OSV.dev Advisories** | Vulnerabilities affecting globally installed Python and npm packages. |
| 🚨 **4. CISA KEV** | Relevant Known Exploited Vulnerabilities. |
| 📢 **5. Ubuntu Security Notices** | Recent Ubuntu security advisories. |
| 💻 **6. Environment Details** | Operating system and development tool versions. |
| 🛡️ **7. Ubuntu Security Status** | Ubuntu security-status or Ubuntu Pro information. |
| ⚠️ **8. Collection Errors** | Data retrieval problems and reporting limitations. |

### 🎨 Severity Classification

The vulnerability dashboard uses three severity levels:

- <img src="https://img.shields.io/badge/HIGH-DC3545?style=flat-square" alt="High"> Critical attention required.
- <img src="https://img.shields.io/badge/MEDIUM-FFC107?style=flat-square" alt="Medium"> Review and evaluate recommended remediation.
- <img src="https://img.shields.io/badge/LOW-28A745?style=flat-square" alt="Low"> Lower-priority security findings.

Severity is determined using CVSS scores when available, otherwise the advisory database severity is used. Missing severity information defaults to MEDIUM.

## ⏰ Automated Scheduling (Optional)

You can schedule a weekly security report using cron.

Open the crontab editor:

```bash
crontab -e
```

Add the following entry:

```cron
0 8 * * 1 /home/artan/WSL-SEC-Report/wsl-security-report.sh >/dev/null 2>&1
```

This schedules the report every Monday at 08:00.

**Note:** For unattended automatic patching, configure passwordless sudo appropriately. Otherwise, use `--no-patch` for scheduled reporting.

## ⚠️ Important Security Considerations & Limitations

Please review the following before using the toolkit.

### `update.sh` — System-Level Changes

- The script can terminate processes holding APT/dpkg locks.
- It executes `dpkg --configure -a`.
- It performs a full APT upgrade and package cleanup.
- It uses `pip --break-system-packages` for selected package upgrades.

**Do not run it while another package-management operation is in progress.** Review the script before execution.

### User-Specific Configuration

The maintenance script contains environment-specific settings, including:

- Disabled Google Cloud SDK APT source filename.
- Terraform package hold.
- Curated pip upgrade list.
- User-specific paths.

Adjust these settings before using the toolkit on another system.

### Vulnerability Scanning Scope

- OSV scanning covers globally installed PyPI and npm packages only.
- Python virtual environments are not scanned.
- APT-installed packages are not included in the OSV scan.
- CISA KEV filtering is keyword-based and may produce false positives or miss relevant entries.

### Automatic Patching

Automatic patching modifies your Ubuntu installation.

For a safer initial assessment, run:

```bash
./wsl-security-report.sh --no-patch
```

Review the generated HTML report before enabling automatic patching.

## 🛠️ Recommended Workflow

```text
       ┌──────────────────────────┐
       │   Start WSL / Ubuntu     │
       └────────────┬─────────────┘
                    │
                    ▼
       ┌──────────────────────────┐
       │   Run update.sh          │
       │   Full system maintenance│
       └────────────┬─────────────┘
                    │
                    ▼
       ┌──────────────────────────┐
       │ Run Security Report      │
       │ APT + OSV + CISA + USN   │
       └────────────┬─────────────┘
                    │
                    ▼
       ┌──────────────────────────┐
       │ Generate HTML Dashboard  │
       └────────────┬─────────────┘
                    │
                    ▼
       ┌──────────────────────────┐
       │ Review Security Findings │
       │ Verify Patch Status      │
       └──────────────────────────┘
```

## 📜 License

No open-source license has currently been specified.

If you intend to distribute or publish this project, consider adding an explicit license such as the [MIT License](https://opensource.org/license/mit).

---

<p align="center">
  <b>🛡️ WSL Security Report</b><br>
  <i>Security visibility. Controlled patching. Better-maintained systems.</i>
  <br><br>
  © Copyright 2026 <b>Artan V.</b> All rights reserved.
</p># WSL-Security-Update
