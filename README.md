<h1 align="center">🦉 OPolicy</h1>

<p align="center"><b>Password Policy Auditor & Advisor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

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
OPolicy --help

# without installing:
python3 -m opolicy --help
```

## 🗂️ Project layout

A Python package (`opolicy/`): `cli`, `compare`, `compliance`, `config`, `constants`, `deps`, `entry_point`, `export`, `interactive`, `list_audit`, `menu`, `parser`, `patterns`, `policy_model`, `presets`, `remediation`, `render`, `standards`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
