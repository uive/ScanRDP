# Security Policy

## Supported scope

Security fixes are considered for the current `scanrdp/0.1.0` branch, especially
for the ScanRDP-specific direct-IP path:

- fixed TCP 929 listener and firewall helper;
- peer identity, TOFU pinning, trusted controllers, and recent connections;
- in-process allowlist enforcement;
- single-file packer extraction and launch behavior.

Vulnerabilities in inherited RustDesk components are still welcome, but please
state whether you reproduced them through the ScanRDP direct-IP workflow or
through an upstream ID/relay path.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for
`github.com/uive/ScanRDP` if it is enabled. If it is not, contact the
maintainer privately through GitHub rather than opening a public issue.

Include:

- affected version and branch;
- reproduction steps and whether administrator rights were required;
- expected and actual behavior;
- any log lines that identify the failing component.

Please do not publish exploit details until a fix or workaround is available.

## Disclaimer

ScanRDP is for authorized administration only. Reports that depend on
unauthorized access to another person's machine are out of scope.
