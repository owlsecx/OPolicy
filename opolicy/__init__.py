

#!/usr/bin/env python3
# ============================================================
#           OPolicy — Password Policy Auditor & Advisor
#     Builder | Parser | Standards | List Audit | Patterns
#       Compare | Remediation | PAM | GPO | Keycloak | IAM
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 2.0.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Interactive policy builder — length, complexity,
#          history, lockout, MFA, expiry, blocklist, breach
#          screening, paste, hints, KBA; scored A+…F report
#   [NEW]  Policy parser — JSON, key=value, free text, Windows
#          secedit INF / `net accounts` / GPO, Linux PAM
#          (pwquality, pam_unix, faillock, login.defs), AWS IAM
#          JSON and Keycloak policy strings
#   [NEW]  Standards engine — NIST SP 800-63B, CIS, PCI-DSS 4.0,
#          ISO 27001, Microsoft, Google Workspace, AD defaults
#          with per-control pass / fail / warn and coverage %
#   [NEW]  Password-list auditor (plaintext only) — length
#          histogram, charset mix, entropy, keyboard walks,
#          dates, leetspeak, repeats, sequences, reused
#          prefixes / suffixes, compliance % vs a policy
#   [NEW]  Breach-pattern detector — offline pattern library
#          (season+year, Name123!, qwerty, company+year, ...)
#   [NEW]  Policy comparison — field diff and gap analysis
#   [NEW]  Remediation generator — pam_pwquality, faillock,
#          GPO registry / PowerShell, FreeIPA, Keycloak, Okta,
#          AWS IAM password policy JSON
#   [NEW]  Save report (TXT / CSV / JSON) with location chooser
#   [NEW]  Full CLI mode (-p policy.json --standard all, ...)
#   [SAFE] Never cracks hashes, never calls online breach APIs
# ============================================================

from .entry_point import main
