[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [Parameter(Mandatory = $true)][string]$SysmonExe
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $ConfigPath)) { throw "Sysmon config not found at $ConfigPath" }
if (-not (Test-Path $SysmonExe))  { throw "Sysmon binary not found at $SysmonExe" }

# Back up the stock config once, so the additions are reversible.
$bak = "$ConfigPath.pre-webshell.bak"
if (-not (Test-Path $bak)) { Copy-Item $ConfigPath $bak }

[xml]$x = Get-Content $ConfigPath
$fc = $x.SelectSingleNode("//FileCreate[@onmatch='include']")
if ($null -eq $fc) { throw "FileCreate include RuleGroup not found in $ConfigPath" }

# FileCreate include rules to add (ATT&CK T1505.003 - Server Software Component: Web Shell).
# The C:\inetpub\ begin-with rule catches webshell drops AND attacker tooling staged under the web
# root (e.g. a privesc binary uploaded via an insecure upload form). The extension rules catch
# server-side scripts written anywhere on disk.
$rules = @(
    @{ name = 'T1505.003-WebRoot';  cond = 'begin with'; val = 'C:\inetpub\' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.aspx' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.asmx' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.ashx' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.asax' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.ascx' },
    @{ name = 'T1505.003-WebShell'; cond = 'end with';   val = '.asp' }
)

$added = 0
foreach ($r in $rules) {
    $existing = $fc.ChildNodes | Where-Object {
        $_.NodeType -eq 'Element' -and $_.condition -eq $r.cond -and $_.'#text' -eq $r.val
    }
    if ($existing) { continue }
    $e = $x.CreateElement('TargetFilename')
    $e.SetAttribute('name', $r.name)
    $e.SetAttribute('condition', $r.cond)
    $e.InnerText = $r.val
    [void]$fc.AppendChild($e)
    $added++
}

if ($added -gt 0) {
    $x.Save($ConfigPath)
    # Hot-reload the running Sysmon driver; validates the schema and applies with no service restart.
    & $SysmonExe -c $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sysmon -c reload failed (exit $LASTEXITCODE)" }
    Write-Output "CHANGED added=$added reloaded=1"
} else {
    Write-Output "OK added=0 reloaded=0"
}
