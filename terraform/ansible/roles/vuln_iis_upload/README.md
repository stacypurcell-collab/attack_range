# vuln_iis_upload

Deploys an intentionally **insecure file-upload** ASP.NET page that saves uploaded files — with no
extension, content-type, or size validation — into a web-reachable directory whose `.aspx` executes.
This reproduces the classic **unrestricted upload → web shell** surface.

The role ships **only the benign upload handler**. It never writes a web shell; the payload is
supplied by the range's red-team tooling (Kali/ARTEX) during an experiment.

## ATT&CK
- T1505.003 (Server Software Component: Web Shell), reached via T1190 (Exploit Public-Facing App)

## Detect (Splunk, validated range telemetry)
- New server-side file in the upload dir: `index=win EventCode=11 TargetFilename="*\\uploads\\*" TargetFilename IN ("*.aspx","*.asmx","*.ashx")`
- Web shell execution: `index=win EventCode=1 ParentImage="*\\w3wp.exe" Image IN ("*\\cmd.exe","*\\powershell.exe")`
- Network: `index=zeek sourcetype=bro:http:json method=POST uri="*upload.aspx*"` then a GET of the uploaded file

## Prevent
- Allow-list permitted upload types; reject executable extensions
- Store uploads **outside** the webroot, or in a directory with execution disabled
- Enforce size limits and rename stored files to a server-generated name

## Variables
See `defaults/main.yml` — site, upload dir, page name, app pool.
