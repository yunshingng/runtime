# WPF restrictive-XAML validation harness

This is a lab-only harness for the WPF restrictive-XAML URI-filtering report.

## Public Windows CI

The public GitHub Actions job builds the WPF application on Windows and checks that the generated XPS package contains six absolute `FixedPage.NavigateUri` targets, each with the same unique run ID. It does not claim to simulate clicking links or prove SMB/NTLM behavior.

## Two-machine full E2E

Use two Windows machines that you control, isolated from production:
1. On the SMB/XAML server, run elevated `setup-smb-target.ps1 -ClientIp <client-ip>`. Use a disposable password.
2. On the client, run elevated `setup-client-user.ps1` with the same disposable password.
3. On the server, start elevated `serve-xaml.ps1 -SmbHost <server-ip>`.
4. In a non-elevated shell running as the dedicated client test user, run `run-xps-e2e.ps1 -SmbHost <server-ip> -XamlBaseUrl http://<server-ip>:8765/`.
5. Click all six links in order, pressing Back after each one. Preserve the client report and server HTTP log.
6. On the SMB server, run `collect-smb-evidence.ps1 -ClientIp <client-ip> -Since <test-start-time>`.
7. After preserving evidence, run `cleanup-smb-target.ps1 -RestoreAuditPolicy` and optionally `-DeleteTestUser`. Use cleanup only on the isolated server: auditpol restore replaces the full local audit policy.

The six routes are:
- `allowed-control`: ordinary external XAML should load.
- `disallowed-control`: the custom sentinel type should be rejected by the restrictive reader.
- `uri-control`: an ImageSource URI to a distinct `uri-control.png` file is the negative control and should be blocked.
- `cursor`, `font`, `color`: the three TypeConverter paths under investigation.

## Evidence interpretation

- Client `NAVIGATED` / `LOAD_COMPLETED` / `NAVIGATION_FAILED`: WPF navigation result.
- HTTP server log: proves the XPS link reached the controlled XAML endpoint.
- Security Event 5145: share-level access-check metadata; by itself it does **not** prove a file read.
- Security Event 4663 with ReadData: audited object access, stronger evidence of an actual file read.
- Security Event 4624, LogonType 3, AuthenticationPackageName NTLM: successful NTLM network logon. It does **not** prove plaintext password or NTLM response disclosure.
- Event 4625: failed network logon / authentication attempt.

Correlate route, run ID, source IP, test account, file name, and time window. Do not claim full E2E success unless the navigation, HTTP request, and matching SMB evidence are all present. Do not use production credentials, shares, or third-party hosts.
