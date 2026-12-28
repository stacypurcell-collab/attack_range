# vuln_iis_kerberoast

Makes the IIS host **Kerberoastable**: creates a domain **service account** with an **SPN** and runs
the site's application pool under it. Any domain user can then request a service ticket for the SPN
and crack it offline to recover the account password. The password is an intentionally weak lab value
so cracking succeeds in the range.

This role spans two hosts: the account + SPN are created on the **DC** (`delegate_to`), and the app
pool identity is set on the **IIS** host. It is **target configuration only** — the Kerberoast request
and offline crack are performed by the range's red-team tooling (Kali/ARTEX), never by this role.

## ATT&CK
- T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)

## Detect (Splunk, validated range telemetry)
- `index=win EventCode=4769 Service_Name="svc_iis*" Ticket_Encryption_Type=0x17` (RC4 service ticket)
- One principal requesting service tickets for **many** SPNs in a short window
- Correlate 4769 (RC4) with a subsequent interactive/service logon by the cracked account

## Prevent
- Use a **gMSA** or a 25+ character random password for the service account
- Enforce **AES** ticket encryption (disable RC4) on the account
- Alert on 4769 requests with RC4 encryption, and on accounts with SPNs that have weak passwords

## Variables
See `defaults/main.yml` — DC host, domain/NetBIOS, account name, (weak lab) password, SPN, app pool.
Adjust the domain values if your range does not use `attackrange.local`.
