# Check-Compromise

A read-only Windows compromise check. It collects the evidence you would normally gather
by hand from Autoruns, TCPView, Defender and Event Viewer into one JSON report and one
readable Markdown summary.

It is meant for defenders, helpdesk staff and anyone who needs a first pass on a Windows
machine: what starts automatically, what is talking to the network, what Defender thinks,
and what the event log recorded. It raises findings, it does not make decisions.

## What it does

- System summary: computer name, OS build, who is running it, whether it is elevated.
- Defender: real-time protection, signature version and age, last scans, recent detections.
- Network: established TCP connections with the owning process, flagging outbound ones.
- Persistence: Run and RunOnce keys, non-system services, and Sysinternals autoruns when asked.
- Events: security log cleared, new services installed, new users, process creation.

## What it does not do

- It changes nothing. No registry writes, no service changes, no Defender changes, no deletions.
- It is not a malware scanner and cannot prove a machine is clean.
- It does not upload anything anywhere. The report stays on the machine.

## Usage

```powershell
.\Check-Compromise.ps1 -OutputPath C:\Temp\check
.\Check-Compromise.ps1 -OutputPath C:\Temp\check -IncludeAutoruns -SysinternalsPath C:\Tools\Sysinternals
```

Parameters: `-OutputPath`, `-IncludeAutoruns`, `-SysinternalsPath`, `-EventDays` (default 7).

Run it from an elevated PowerShell session for the fullest event log coverage. Without
elevation it still runs and records what it could not read.

## Output

`compromise-report.json` (full data) and `compromise-report.md` (findings table and counts).
Every finding carries a severity of `Info`, `Review` or `High`, and the reason it was raised.

## Tests

```powershell
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force
Invoke-Pester ./tests
```

The suite checks that the script parses, runs, writes both files, and that the report has the
expected sections. CI runs it on `windows-latest` and publishes the report as an artifact.

## Licence

MIT.
