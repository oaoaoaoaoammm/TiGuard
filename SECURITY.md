# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Ti Guard** (for example: parser crash/DoS, secret redaction bypass, accidental network egress, false-negative provenance bypass, or privilege escalation), please **do not** open a public issue with exploit details.

- **Security Contact:** `[НУЖНО РЕШЕНИЕ ПОЛЬЗОВАТЕЛЯ]` *(add a private reporting email, PGP fingerprint, or enable GitHub Private Vulnerability Reporting before publishing this repository).*

## Scope Notes

- Ti Guard is a local-only static/telemetry scanner for Android security professionals.
- The only intentional outbound network call is the manual, user-triggered HTTPS sync to `cisa.gov` (`CveSyncManager.syncFromCisaKev()`). Any other outbound traffic is a high-severity bug.
- Localhost socket probes (`127.0.0.1`) are strictly loopback-only.
- Private `/data/data/<pkg>` cache inspection is `UNAVAILABLE_NO_ROOT` without explicit root privileges.

## Supported Versions

| Version | Supported |
|---|---|
| `4.x` | Yes (current) |
| `< 4.0` | No |
