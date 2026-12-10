<#
.SYNOPSIS
    Exports Windows Security, System and Sysmon events to JSON Lines for threat-detector.

.EXAMPLE
    .\Export-SecurityEvents.ps1 -Hours 24 -Path .\events.jsonl
    threat-detector .\events.jsonl

.NOTES
    Run as Administrator (reading the Security log needs it). Read-only: nothing on the host is changed.
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$Path = ".\events.jsonl"
)

$ErrorActionPreference = "Stop"
$start = (Get-Date).AddHours(-$Hours)

$queries = @(
    @{ LogName = "Security"; Id = 1102, 4624, 4625, 4688, 4728, 4732, 4756; StartTime = $start },
    @{ LogName = "System"; Id = 104, 7045; StartTime = $start },
    @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 1, 10; StartTime = $start }
)

$fullPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $Path))
$writer = [System.IO.StreamWriter]::new($fullPath, $false, [System.Text.UTF8Encoding]::new($false))
$count = 0
try {
    foreach ($query in $queries) {
        try {
            $events = Get-WinEvent -FilterHashtable $query -ErrorAction Stop
        } catch {
            Write-Warning "Skipping $($query.LogName): $($_.Exception.Message)"
            continue
        }

        foreach ($event in $events) {
            $xml = [xml]$event.ToXml()
            $data = [ordered]@{}
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $data[$d.Name] = [string]$d.'#text' }
            }
            # Event 1102 keeps its fields under UserData instead of EventData.
            if ($xml.Event.UserData) {
                foreach ($node in $xml.Event.UserData.FirstChild.ChildNodes) { $data[$node.LocalName] = $node.InnerText }
            }

            $record = [ordered]@{
                TimeCreated = $event.TimeCreated.ToUniversalTime().ToString("o")
                Id          = $event.Id
                Provider    = $event.ProviderName
                Computer    = $event.MachineName
                Data        = $data
            }
            $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 4))
            $count++
        }
    }
} finally {
    $writer.Dispose()
}

Write-Host "Exported $count events to $Path"
