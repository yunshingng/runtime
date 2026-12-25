# WPF restrictive-XAML validation harness

This is a lab-only harness for the WPF restrictive-XAML URI-filtering report.

## Public CI scope

The Windows Actions job builds the WPF project and verifies the generated XPS package contains the three expected absolute `FixedPage.NavigateUri` targets (Cursor, FontFamily, ContextColor), each carrying the same unique run ID. This is a package/build validation, **not** proof that a user clicked the links, that external XAML was parsed, or that SMB/NTLM was reached.

## Full two-machine validation

The interactive client and server scripts are intended for two Windows machines that you control:
- the client runs the WPF viewer as a dedicated standard local account;
- the server hosts the controlled HTTP XAML endpoints and a read-only SMB share;
- correlate the client navigation log, HTTP request log, and server Security events.

Do not use production credentials, production file shares, or third-party SMB hosts. Use a disposable lab account and isolated machines. The setup changes audit policy and firewall rules; cleanup is provided. Run cleanup only on the dedicated lab server.

## Evidence interpretation

- HTTP request log: proves the XPS navigation reached the controlled XAML endpoint.
- Security Event 5145: share-level access check metadata; by itself it does **not** prove a file read.
- Security Event 4663 with ReadData: audited object access, stronger evidence of an actual file read.
- Security Event 4624, LogonType 3, AuthenticationPackageName NTLM: successful NTLM network logon. It does **not** prove plaintext password or NTLM response disclosure.
- Event 4625: failed network logon / authentication attempt.

Record the exact Windows build, .NET runtime, and WPF assembly file versions. Do not claim full E2E success unless each link, corresponding HTTP request, and matching SMB evidence are correlated by run ID, source IP, account, and time window.
