# WPF restrictive-XAML validation harness

This is a lab-only harness for the WPF restrictive-XAML URI-filtering report.

## Public Windows CI

The public workflow is [WPF restrictive XAML E2E harness](https://github.com/yunshingng/runtime/actions/workflows/wpf-xaml-public-e2e.yml) on branch `wpf-xaml-public-e2e`.

It runs on a Windows GitHub-hosted runner and:

1. Builds the WPF client against .NET 10 and records the loaded WPF assembly versions.
2. Generates an XPS package with six `FixedPage.NavigateUri` links on `Glyphs` elements and validates the package parts and unique run ID.
3. Uses WPF's internal `Hyperlink.RaiseNavigate` dispatch on each live XPS `Glyphs` element. The WPF source documents this method as the navigation path used by click and automation. `NavigationService.IsXpsOriginatedNavigation` recognizes `Glyphs` with `FixedPage.NavigateUri` and marks the target navigation unsafe, so the external XAML is loaded through the restrictive XAML path.
4. Confirms all six XPS links reach the controlled HTTP XAML server.
5. Checks that the disallowed custom sentinel remains uninstantiated (instance count stays at the unrestricted positive-control baseline) and that the `Image.Source` URI negative control produces no SMB ReadData-granted event.
6. Correlates SMB Security Event 5145 access checks with the three suspected resources.

Latest public run: [run 51781094068](https://github.com/yunshingng/runtime/actions/runs/51781094068). The artifact is available from that run's Artifacts section.

### Evidence interpretation and limitations

- Event 5145 for `probe.cur`, `arial.ttf`, and `profile.icm` contains an access mask including ReadData and a granted ReadData access check. The events occur within milliseconds of the matching `cursor.xaml`, `font.xaml`, and `color.xaml` HTTP request, respectively.
- The `uri-control.png` negative control has no matching 5145 ReadData-granted event.
- A local-file Event 4663 calibration succeeds, proving the runner's File System audit policy and SACL work for local file reads. The same hosted runner does not emit Event 4663 for the SMB loopback read calibration. Therefore Event 5145 is reported only as a granted share-level access check; it is **not** represented as proof that file bytes were read.
- NTLM authentication is not confirmed by the loopback workflow: no matching 4624/4625 NTLM network logon is observed. A separate two-machine Windows test is required to establish remote NTLM behavior.
- The workflow uses .NET 10.0.16 on the hosted runner. The relevant `RestrictiveXamlXmlReader.cs` source is identical between the `dotnet/dotnet` `v10.0.15` and `v10.0.16` tags; this is source parity, not a claim that the CI executed the 10.0.15 binaries.

## Two-machine full E2E

Use two Windows machines that you control, isolated from production:
1. On the SMB/XAML server, run elevated `setup-smb-target.ps1 -ClientIp <client-ip>`. Use a disposable password.
2. On the client, run elevated `setup-client-user.ps1` with the same disposable password.
3. On the server, start elevated `serve-xaml.ps1 -SmbHost <server-ip>`.
4. In a non-elevated shell running as the dedicated client test user, run `run-xps-e2e.ps1 -SmbHost <server-ip> -XamlBaseUrl http://<server-ip>:8765/`.
5. Click all six links in order, pressing Back after each one. Preserve the client report and server HTTP log.
6. On the SMB server, run `collect-smb-evidence.ps1 -ClientIp <client-ip> -Since <test-start-time>`.
7. After preserving evidence, run `cleanup-smb-target.ps1 -RestoreAuditPolicy` and optionally `-DeleteTestUser`. Use cleanup only on the isolated server: `auditpol /restore` replaces the full local audit policy.

The six routes are:
- `allowed-control`: ordinary external XAML should load.
- `disallowed-control`: the custom sentinel type should be rejected by the restrictive reader.
- `uri-control`: an `ImageSource` URI to a distinct `uri-control.png` file is the negative control and should be blocked.
- `cursor`, `font`, `color`: the three TypeConverter paths under investigation.

## Evidence interpretation

- Client `NAVIGATED` / `LOAD_COMPLETED` / `NAVIGATION_FAILED`: WPF navigation result.
- HTTP server log: proves the XPS link reached the controlled XAML endpoint.
- Security Event 5145: share-level access-check metadata; by itself it does **not** prove a file read.
- Security Event 4663 with ReadData: audited object access, stronger evidence of an actual file read.
- Security Event 4624, LogonType 3, AuthenticationPackageName NTLM: successful NTLM network logon. It does **not** prove plaintext password or NTLM response disclosure.
- Event 4625: failed network logon / authentication attempt.

Correlate route, run ID, source IP, test account, file name, and time window. Do not claim full two-machine E2E success unless the navigation, HTTP request, and matching SMB evidence are all present. Do not use production credentials, shares, or third-party hosts.
