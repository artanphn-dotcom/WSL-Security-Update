# WSL Security Update

<p align="center">
  <img src="./WSL_Security_Report.png" alt="WSL Security Update dashboard preview" width="100%">
</p>

<h3 align="center">Ubuntu security intelligence, maintenance automation, and patch visibility for WSL</h3>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Ubuntu%20on%20WSL-E95420?style=for-the-badge&logo=ubuntu&logoColor=white" alt="Ubuntu WSL">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/Report-HTML%20Dashboard-0F172A?style=for-the-badge" alt="HTML dashboard">
  <img src="https://img.shields.io/badge/Security-APT%20%7C%20OSV%20%7C%20CISA-2EA44F?style=for-the-badge&logo=linux&logoColor=white" alt="Security data sources">
</p>

---

## Overview

WSL Security Update is a practical security-monitoring toolkit for Ubuntu running under WSL. It combines a security report generator with a maintenance wrapper that can refresh packages, apply Ubuntu security updates, optionally update global npm packages, and optionally upgrade a curated set of Python packages while regenerating the HTML dashboard.

The project outputs a polished, self-contained HTML report that summarizes:

- APT upgrade candidates and security patch status
- OSV advisories for globally installed Python and npm packages
- CISA Known Exploited Vulnerabilities relevant to Linux and developer tooling
- Recent Ubuntu Security Notices (USN)
- Environment metadata and installed developer-tool versions
- Error and limitation notes for transparency

## Why it exists

WSL systems often drift into a stale or partially maintained state because standard Ubuntu updates and developer tooling are managed in different places. This project helps you:

- understand what is vulnerable or outdated
- patch only the relevant Ubuntu security upgrades
- keep a clean record of the current security posture
- automate routine maintenance without losing visibility into the results

## Features

- APT inventory and upgrade candidate detection
- Ubuntu security-only patching mode
- Optional global `npm` updates
- Optional targeted Python package upgrades via `pip`
- HTML report generation with a more modern 2027-style dashboard layout
- CISA KEV matching and Ubuntu USN feed collection
- Run-time safety flags such as `--dry-run`, `--no-report`, and `--security-only`

## Project structure

```text
WSL-Security-Update/
├── wsl-security-report.sh   # Security scanner and HTML generator
├── update.sh                # Companion updater / maintenance wrapper
├── run-on-start.sh          # Optional startup helper
├── WSL_Security_Report.png  # Dashboard preview image
├── README.md                # Project documentation
├── wsl-security-*.html      # Generated reports
└── update1.sh               # Additional updater variant / legacy reference
```

## Requirements

| Requirement | Details |
|:---|:---|
| OS | Ubuntu running on WSL2 |
| Python | Python 3.8 or newer |
| Permissions | `sudo` access is recommended for package changes |
| Internet | Required for OSV, Ubuntu feeds, and CISA KEV data |
| Optional tools | `npm`, `python3 -m pip`, `apt-get`, `ubuntu-security-status` or Ubuntu Pro |

## External data sources

- [OSV.dev](https://osv.dev/) — open-source vulnerability database
- [Ubuntu Security Notices](https://ubuntu.com/security/notices) — official Ubuntu advisories
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — active exploitation catalog

## Quick start

### 1. Make scripts executable

```bash
chmod +x wsl-security-report.sh update.sh run-on-start.sh scripts/validate-project.sh
```

### 2. Validate the project before a maintenance pass

```bash
./scripts/validate-project.sh
```

This performs a fast smoke check for file presence, shell syntax, Python syntax, CLI help, and the documented updater command contract.

### 3. Run a full maintenance pass

```bash
./update.sh
```

This performs APT refresh and upgrade work, optionally updates global npm packages and selected pip targets, then regenerates the HTML security report unless you pass `--no-report`.

### 4. Run only the security-focused package update

```bash
./update.sh --security-only
```

This limits the APT action to Ubuntu security/ESM-related candidates.

### 5. Run with extra tooling updates

```bash
./update.sh --all
./update.sh --with-npm
./update.sh --with-pip
```

- `--all` enables APT + npm + selected pip updates + report generation
- `--with-npm` adds global npm package updates
- `--with-pip` adds curated Python package upgrades

### 6. Skip report generation

```bash
./update.sh --no-report
```

This keeps the system maintenance work but skips the HTML report refresh.

### 7. Preview without changing anything

```bash
./update.sh --dry-run
```

This shows what would be upgraded without applying changes.

### 8. Generate a report without patching

```bash
./wsl-security-report.sh --no-patch
```

This produces the dashboard without automatically applying Ubuntu security updates.

### 9. Write the report to a custom path

```bash
./wsl-security-report.sh --out ~/reports/wsl-security.html
```

By default, generated HTML reports are written to the same folder as the project scripts, so they stay next to the other project files.

## Script usage reference

### `update.sh`

```bash
./update.sh                      # APT update + full upgrade + HTML report
./update.sh --security-only      # Only upgrade *-security / ESM candidate packages
./update.sh --with-npm           # Add global npm package updates
./update.sh --with-pip           # Add targeted pip updates
./update.sh --all                # APT + npm + selected pip + report
./update.sh --no-report          # Skip running wsl-security-report.sh
./update.sh --dry-run            # Preview APT upgrades without changing anything
./update.sh --skip-system-pip    # Tell the scanner to ignore system-owned Python packages
./update.sh --scanner /path/to/script.sh  # Override the scanner path
./update.sh -h                  # Show usage help
```

### `wsl-security-report.sh`

```bash
./wsl-security-report.sh
./wsl-security-report.sh --no-patch
./wsl-security-report.sh --skip-system-pip
./wsl-security-report.sh --no-osv-enrich
./wsl-security-report.sh --out ~/reports/security.html
```

## HTML dashboard

The report is generated as a self-contained HTML document and includes the following sections:

- Security summary and action banner
- APT upgrade candidates
- OSV advisories for installed packages
- CISA KEV matches
- Ubuntu security notices (USN)
- Developer tooling inventory
- Ubuntu security status output
- Collection errors and limitations

The design uses a darker, more modern executive dashboard aesthetic with stronger visual hierarchy, card-based summaries, and clearer status colors for high, medium, and low risk.

## Recommended workflow

```text
Start WSL / Ubuntu
        ↓
Review update.sh options
        ↓
Run security-only or full maintenance pass
        ↓
Generate HTML security dashboard
        ↓
Review findings and patch status
        ↓
Repeat on a regular schedule
```

## Important security notes

### `update.sh` changes system state

This script performs package manager actions and may:

- terminate processes holding APT or dpkg lock files
- run `dpkg --configure -a`
- apply full APT upgrades or security-only upgrades
- update selected `pip` and `npm` packages

Review the script before running it on a system with active package-management work.

### Safety recommendations

- Prefer `--dry-run` before a full maintenance cycle
- Use `--security-only` when you want a narrower, lower-risk update path
- Run `./wsl-security-report.sh --no-patch` before enabling automatic patching for the first time
- Keep `sudo` access controlled and avoid unattended package operations unless they are expected

### Vulnerability scan scope

- OSV scanning focuses on globally installed Python and npm packages
- Virtual environments are not automatically included
- APT packages are not scanned in the same OSV pass
- CISA KEV matching is keyword-based and may have false positives or false negatives

## License

No explicit license has been defined for this repository yet.

If you intend to distribute or publish the project, add a clear license such as the MIT License.

---

<p align="center">
  <b>WSL Security Update</b><br>
  <i>Security visibility. Controlled patching. Better-maintained systems.</i>
  <br><br>
  © Copyright 2026 <b>Artan V.</b> All rights reserved.
</p>

