<h1 align="center">🦉 OPolicy</h1>

<p align="center"><b>Password Policy Auditor & Advisor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPolicy/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPolicy is a password-policy auditor and hardening advisor. It builds, parses and compares password policies from formats such as JSON, PAM, Windows GPO/secedit, AWS IAM and Keycloak, and evaluates them against standards including NIST SP 800-63B, CIS and PCI-DSS. It performs no cracking and uses no online APIs.


## ✨ Features

- Interactive policy builder covering length, complexity, lockout, MFA and breach screening
- Policy parser for JSON, PAM, Windows GPO/secedit, AWS IAM and Keycloak formats
- Standards engine (NIST, CIS, PCI-DSS, ISO 27001, Microsoft, Google) with per-control results
- Plaintext password-list auditor with entropy, pattern and compliance analysis
- Offline breach-pattern detection and policy-to-policy comparison
- Fleet scorecard: audit every policy file in a directory in one pass (`--batch`) with TXT/CSV/JSON output
- Remediation generator (pam_pwquality, faillock, GPO, FreeIPA, Keycloak, Okta, AWS IAM) with TXT/CSV/JSON export


## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPolicy.git
cd OPolicy
pip install .          # installs the `OPolicy` command
# or run it without installing:
python3 -m opolicy
```

## 🚀 Usage

```bash
OPolicy                                  # interactive menu
OPolicy -p policy.json -s nist,cis
OPolicy --audit-list passwords.txt --company acme
OPolicy -p policyA.json --compare policyB.json
OPolicy --batch /etc/policies/ --format json -o fleet.json   # fleet scorecard
OPolicy --help

# without installing:
python3 -m opolicy --help
```

## 🗂️ Project layout

A Python package (`opolicy/`): `cli`, `compare`, `compliance`, `config`, `constants`, `deps`, `entry_point`, `export`, `interactive`, `list_audit`, `menu`, `parser`, `patterns`, `policy_model`, `presets`, `remediation`, `render`, `standards`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPolicy/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
