<#
.SYNOPSIS
    Exports Windows Security events for security-log-monitor as JSON Lines.

.DESCRIPTION
    Reads the logon, account-management and log-clearing events that
    security-log-monitor's rules use from the Security event log (or from a saved
    .evtx file) and writes one compact JSON object per line:

      {"TimeCreated":"2026-12-01T14:03:22.1234567Z","EventId":4625,"RecordId":81231,
       "Computer":"PC01","Provider":"Microsoft-Windows-Security-Auditing",
       "Data":{"TargetUserName":"Administrator","IpAddress":"10.0.0.7",...}}

    Event IDs exported:
      4624  An account was successfully logged on
      4625  An account failed to log on
      4720  A user account was created
      4728  A member was added to a security-enabled global group
      4732  A member was added to a security-enabled local group
      4756  A member was added to a security-enabled universal group
      1102  The audit log was cleared

    Times are written in UTC (ISO 8601 round-trip format). The file is UTF-8
    without a byte order mark. Reading the live Security log requires an
    elevated ("Run as administrator") PowerShell session; reading a saved .evtx
    file does not.

    The script only reads events. It changes no settings and sends nothing over
    the network.

.PARAMETER Hours
    How far back to read, in hours. Default 24. Ignored when -EvtxPath is used
    unless you pass it explicitly.

.PARAMETER OutFile
    Where to write the JSON Lines file. Default: .\windows-security.jsonl
    Parent folders are created if needed. An existing file is overwritten.

.PARAMETER MaxEvents
    Upper limit on events read, newest first. Default 200000.

.PARAMETER EvtxPath
    Read from a saved .evtx file (for example one exported from Event Viewer
    or copied from another machine) instead of the live Security log.

.EXAMPLE
    .\Export-SecurityEvents.ps1
    Exports the last 24 hours to .\windows-security.jsonl (run as administrator).

.EXAMPLE
    .\Export-SecurityEvents.ps1 -Hours 168 -OutFile C:\slm\logs\security.jsonl
    Exports the last 7 days.

.EXAMPLE
    .\Export-SecurityEvents.ps1 -EvtxPath .\Security-backup.evtx -OutFile .\old.jsonl
    Converts a saved event log file.

.NOTES
    If successful logons (4624/4625) are missing, enable auditing:
      auditpol /set /subcategory:"Logon" /success:enable /failure:enable
      auditpol /set /subcategory:"User Account Management" /success:enable
      auditpol /set /subcategory:"Security Group Management" /success:enable
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 87600)]
    [int]$Hours = 24,

    [ValidateNotNullOrEmpty()]
    [string]$OutFile = 'windows-security.jsonl',

    [ValidateRange(1, 5000000)]
    [int]$MaxEvents = 200000,

    [string]$EvtxPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$eventIds = @(4624, 4625, 4720, 4728, 4732, 4756, 1102)

$filter = @{ Id = $eventIds }
if ($EvtxPath) {
    $filter['Path'] = (Resolve-Path -LiteralPath $EvtxPath).ProviderPath
    if ($PSBoundParameters.ContainsKey('Hours')) {
        $filter['StartTime'] = (Get-Date).AddHours(-$Hours)
    }
}
else {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $identity
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Reading the Security log needs an elevated PowerShell. Right-click PowerShell and choose "Run as administrator", or use -EvtxPath with a saved log.'
    }
    $filter['LogName'] = 'Security'
    $filter['StartTime'] = (Get-Date).AddHours(-$Hours)
}

try {
    $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)
}
catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        $events = @()
    }
    else {
        throw
    }
}

# Resolve relative paths against the PowerShell location, not the process directory.
$outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
$outDir = Split-Path -Path $outPath -Parent
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$invariant = [Globalization.CultureInfo]::InvariantCulture
$utf8NoBom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
$writer = New-Object -TypeName System.IO.StreamWriter -ArgumentList $outPath, $false, $utf8NoBom
$written = 0
try {
    foreach ($evt in $events) {
        $xml = [xml]$evt.ToXml()
        $data = [ordered]@{}
        # EventData/Data elements carry Name attributes (most events).
        foreach ($node in $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
            $name = $node.GetAttribute('Name')
            if ($name) {
                $data[$name] = $node.InnerText
            }
        }
        # 1102 stores its fields under UserData/LogFileCleared instead.
        foreach ($node in $xml.SelectNodes("//*[local-name()='UserData']/*/*")) {
            $data[$node.LocalName] = $node.InnerText
        }
        $record = [ordered]@{
            TimeCreated = $evt.TimeCreated.ToUniversalTime().ToString('o', $invariant)
            EventId     = $evt.Id
            RecordId    = $evt.RecordId
            Computer    = $evt.MachineName
            Provider    = $evt.ProviderName
            Data        = $data
        }
        $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 4))
        $written++
    }
}
finally {
    $writer.Dispose()
}

Write-Verbose "Wrote $written events to $outPath"
[pscustomobject]@{
    Events  = $written
    OutFile = $outPath
}
