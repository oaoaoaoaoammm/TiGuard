# Security Policy

## Reporting a Vulnerability

No dedicated private security contact email is configured for this repository.

To report a security issue in **Ti Guard** (for example: parser crash/DoS, secret redaction bypass, accidental network egress, false-negative provenance bypass, or privilege escalation):

- Use **GitHub Private Vulnerability Reporting** if enabled on the repository.
- Otherwise, open an issue in the repository **without** publishing sensitive device data or exploit payloads.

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
