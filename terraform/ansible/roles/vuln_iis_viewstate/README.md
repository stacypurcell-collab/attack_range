# vuln_iis_viewstate

Pins a **static, publicly-known `machineKey`** into the IIS site's `web.config`. Because the
validation/decryption keys are known, ASP.NET **ViewState becomes forgeable**, enabling the classic
ViewState **insecure-deserialization RCE**.

The role only plants the misconfiguration. It ships **no gadget or payload** — ViewState forging and
payload generation are done by the range's red-team tooling (e.g. `ysoserial.net` on the Kali node).
The keys in `defaults/main.yml` are intentionally non-secret lab values; never reuse them anywhere real.

## ATT&CK
- T1190 (Exploit Public-Facing Application) → T1059 (Command and Scripting Interpreter)

## Detect (Splunk, validated range telemetry)
- `index=win EventCode=1 ParentImage="*\\w3wp.exe" Image IN ("*\\cmd.exe","*\\powershell.exe")`
- Application log: .NET deserialization / ViewState MAC validation errors
- Network: anomalous/large `__VIEWSTATE` POST bodies in `index=zeek sourcetype=bro:http:json`

## Prevent
- Remove the static `machineKey`; let ASP.NET auto-generate per-app keys and rotate them
- Keep ViewState MAC enabled and use per-user ViewState (`ViewStateUserKey`)
- Never commit machine keys to source control

## Variables
See `defaults/main.yml` — site path, validation/decryption algorithms and (lab) keys.
