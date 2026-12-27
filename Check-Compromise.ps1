<#
.SYNOPSIS
    Read-only Windows compromise check. Collects persistence, network, Defender and
    event evidence into one report. Changes nothing on the machine.

.DESCRIPTION
    Designed for defenders and helpdesk staff: it gathers what you would otherwise
    collect by hand from Autoruns, TCPView, Defender and Event Viewer, and writes a
    single JSON report plus a readable Markdown summary.

    The script never writes to the registry, never stops or starts services, never
    changes Defender settings, and never deletes files. Its only output is the report
    files under -OutputPath.

.PARAMETER OutputPath
    Folder for the report. Defaults to .\compromise-report-<timestamp>.

.PARAMETER IncludeAutoruns
    Also run Sysinternals autorunsc if it is available (PATH or -SysinternalsPath).

.PARAMETER SysinternalsPath
    Folder holding autorunsc.exe. When empty, the script looks in PATH only.

.PARAMETER EventDays
    How many days of event log to scan. Default 7.

.EXAMPLE
    .\Check-Compromise.ps1 -OutputPath C:\Temp\check

.EXAMPLE
    .\Check-Compromise.ps1 -IncludeAutoruns -SysinternalsPath C:\Tools\Sysinternals
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [switch]$IncludeAutoruns,
    [string]$SysinternalsPath = '',
    [int]$EventDays = 7
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:StartedAt = Get-Date
$script:Findings = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Detail,
        [ValidateSet('Info', 'Review', 'High')][string]$Severity = 'Info',
        [object]$Data
    )
    $script:Findings.Add([pscustomobject]@{
        Area     = $Area
        Severity = $Severity
        Title    = $Title
        Detail   = $Detail
        Data     = $Data
    })
}

function Invoke-Section {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Body
    )
    try {
        return & $Body
    }
    catch {
        Add-Finding -Area $Name -Severity 'Info' -Title "$Name unavailable" -Detail $_.Exception.Message
        return $null
    }
}

function Get-SystemSummary {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        UserName     = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        OS           = $os.Caption
        Version      = $os.Version
        Build        = $os.BuildNumber
        LastBoot     = $os.LastBootUpTime
        IsAdmin      = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

function Get-SafeProperty {
    param([object]$InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-DefenderState {
    $status = Get-MpComputerStatus
    $threats = @()
    try { $threats = @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50) } catch { }

    $realTime = Get-SafeProperty -InputObject $status -Name 'RealTimeProtectionEnabled'
    $sigAge = Get-SafeProperty -InputObject $status -Name 'AntivirusSignatureAge'

    if ($realTime -eq $false) {
        Add-Finding -Area 'Defender' -Severity 'High' -Title 'Real-time protection is off' -Detail 'RealTimeProtectionEnabled is False. Confirm whether this was intentional.'
    }
    if ($null -ne $sigAge -and [int]$sigAge -gt 3) {
        Add-Finding -Area 'Defender' -Severity 'Review' -Title 'Signatures are stale' -Detail ("AntivirusSignatureAge = {0} days." -f $sigAge)
    }
    if ($threats.Count -gt 0) {
        Add-Finding -Area 'Defender' -Severity 'Review' -Title 'Detections recorded' -Detail ("{0} detection record(s) returned." -f $threats.Count) -Data $threats
    }

    [pscustomobject]@{
        AntivirusEnabled          = Get-SafeProperty -InputObject $status -Name 'AntivirusEnabled'
        RealTimeProtectionEnabled = $realTime
        AntivirusSignatureVersion = Get-SafeProperty -InputObject $status -Name 'AntivirusSignatureVersion'
        AntivirusSignatureAge     = $sigAge
        QuickScanAge              = Get-SafeProperty -InputObject $status -Name 'QuickScanAge'
        FullScanAge               = Get-SafeProperty -InputObject $status -Name 'FullScanAge'
        Detections                = $threats
    }
}

function Get-EstablishedConnections {
    $conns = Get-NetTCPConnection -State Established |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
            @{n = 'Process'; e = { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } }
    foreach ($c in $conns) {
        if ($c.RemoteAddress -notmatch '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') {
            Add-Finding -Area 'Network' -Severity 'Info' -Title 'Outbound connection' -Detail ("{0}:{1} -> {2}:{3} ({4})" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.Process)
        }
    }
    $conns
}

function Get-AutorunEntries {
    $exe = 'autorunsc.exe'
    if ($SysinternalsPath) {
        $candidate = Join-Path $SysinternalsPath $exe
        if (Test-Path -LiteralPath $candidate) { $exe = $candidate }
    }
    elseif (-not (Get-Command $exe -ErrorAction SilentlyContinue)) {
        Add-Finding -Area 'Autoruns' -Severity 'Info' -Title 'autorunsc not found' -Detail 'Pass -SysinternalsPath or add Sysinternals to PATH to include autoruns.'
        return $null
    }
    $raw = & $exe -accepteula -nobanner -a * -h -s -c 2>$null
    if (-not $raw) {
        Add-Finding -Area 'Autoruns' -Severity 'Info' -Title 'autorunsc returned nothing' -Detail 'The tool ran but produced no output.'
        return $null
    }
    return ($raw -join "`n")
}

function Get-RunKeys {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $rows = foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p) {
            $item = Get-ItemProperty -LiteralPath $p
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -notlike 'PS*') {
                    [pscustomobject]@{ Key = $p; Name = $prop.Name; Value = $prop.Value }
                }
            }
        }
    }
    foreach ($r in $rows) {
        if ($r.Value -match '(?i)(\\temp\\|\\appdata\\local\\temp|powershell.*-enc|mshta|rundll32.*javascript)') {
            Add-Finding -Area 'Persistence' -Severity 'High' -Title 'Suspicious Run key' -Detail ("{0} = {1}" -f $r.Name, $r.Value) -Data $r
        }
    }
    $rows
}

function Get-NonMicrosoftServices {
    $svc = Get-CimInstance -ClassName Win32_Service |
        Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\windows\\system32' } |
        Select-Object Name, DisplayName, State, StartMode, PathName, StartName
    foreach ($s in $svc) {
        if ($s.PathName -match '(?i)(\\temp\\|\\users\\public|\\appdata\\|powershell|cmd\.exe|mshta)') {
            Add-Finding -Area 'Persistence' -Severity 'High' -Title 'Service from unusual path' -Detail ("{0} -> {1}" -f $s.Name, $s.PathName) -Data $s
        }
    }
    $svc
}

function Get-StartupEvents {
    $since = (Get-Date).AddDays(-1 * [Math]::Abs($EventDays))
    $ids = 1102, 104, 4688, 4698, 4720, 7045
    $events = foreach ($log in 'Security', 'System') {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $since } -ErrorAction Stop |
                Select-Object TimeCreated, Id, LogName, ProviderName, @{n = 'Message'; e = { ($_.Message -split "`n")[0] } }
        }
        catch {
            Add-Finding -Area 'Events' -Severity 'Info' -Title "$log log unavailable" -Detail $_.Exception.Message
        }
    }
    foreach ($e in $events) {
        if ($e.Id -eq 1102) {
            Add-Finding -Area 'Events' -Severity 'High' -Title 'Security log was cleared' -Detail ("1102 at {0}" -f $e.TimeCreated)
        }
        if ($e.Id -eq 7045) {
            Add-Finding -Area 'Events' -Severity 'Review' -Title 'New service installed' -Detail ("7045 at {0}: {1}" -f $e.TimeCreated, $e.Message)
        }
    }
    $events
}

# ---- collect ----
$summary = Invoke-Section -Name 'System' -Body { Get-SystemSummary }
$defender = Invoke-Section -Name 'Defender' -Body { Get-DefenderState }
$connections = Invoke-Section -Name 'Network' -Body { Get-EstablishedConnections }
$runKeys = Invoke-Section -Name 'RunKeys' -Body { Get-RunKeys }
$services = Invoke-Section -Name 'Services' -Body { Get-NonMicrosoftServices }
$events = Invoke-Section -Name 'Events' -Body { Get-StartupEvents }
$autoruns = $null
if ($IncludeAutoruns) {
    $autoruns = Invoke-Section -Name 'Autoruns' -Body { Get-AutorunEntries }
}

if (-not $OutputPath) {
    $stamp = $script:StartedAt.ToString('yyyyMMdd-HHmmss')
    $OutputPath = Join-Path (Get-Location) "compromise-report-$stamp"
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$report = [pscustomobject]@{
    Tool       = 'Check-Compromise'
    Version    = '0.1.0'
    StartedAt  = $script:StartedAt
    FinishedAt = Get-Date
    System     = $summary
    Defender   = $defender
    Network    = $connections
    RunKeys    = $runKeys
    Services   = $services
    Events     = $events
    Autoruns   = $autoruns
    Findings   = $script:Findings
}

$jsonPath = Join-Path $OutputPath 'compromise-report.json'
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

$md = [System.Text.StringBuilder]::new()
[void]$md.AppendLine('# Windows compromise check')
[void]$md.AppendLine('')
[void]$md.AppendLine(('Generated {0} on {1}' -f $report.FinishedAt, $report.System.ComputerName))
[void]$md.AppendLine('')
[void]$md.AppendLine('## Findings')
if ($script:Findings.Count -eq 0) {
    [void]$md.AppendLine('')
    [void]$md.AppendLine('No findings raised by the automated checks. This is not proof the machine is clean.')
}
else {
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Severity | Area | Finding | Detail |')
    [void]$md.AppendLine('| --- | --- | --- | --- |')
    foreach ($f in ($script:Findings | Sort-Object Severity, Area)) {
        [void]$md.AppendLine(('| {0} | {1} | {2} | {3} |' -f $f.Severity, $f.Area, $f.Title, ($f.Detail -replace '\|', '/')))
    }
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Counts')
[void]$md.AppendLine('')
[void]$md.AppendLine(('- Established connections: {0}' -f @($connections).Count))
[void]$md.AppendLine(('- Run key entries: {0}' -f @($runKeys).Count))
[void]$md.AppendLine(('- Non-system services: {0}' -f @($services).Count))
[void]$md.AppendLine(('- Events collected: {0}' -f @($events).Count))
[void]$md.AppendLine('')
[void]$md.AppendLine('Read-only collection. Nothing on the machine was changed.')

$mdPath = Join-Path $OutputPath 'compromise-report.md'
$md.ToString() | Set-Content -LiteralPath $mdPath -Encoding UTF8

[pscustomobject]@{
    JsonReport = $jsonPath
    Markdown   = $mdPath
    Findings   = $script:Findings.Count
    Duration   = ((Get-Date) - $script:StartedAt).TotalSeconds
}
