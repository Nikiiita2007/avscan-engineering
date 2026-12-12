param(
    [Parameter(Mandatory)][string]$Archive,
    [string]$SmokeDb = (Join-Path $PSScriptRoot '../tests/monitor/smoke.db')
)

$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) "avscan smoke $([guid]::NewGuid().ToString('N'))"
$package = Join-Path $root 'AVScan'
$moduleIds = @('antivirus', 'backup_verifier', 'integrity_monitor', 'log_hunter',
    'net_analyzer', 'proc_scanner', 'vuln_scanner', 'windows_event_adapter')
$processNames = @('orchestrator', 'log-hunter', 'vuln-scanner', 'avscan-module', 'proc-scanner',
    'integrity-monitor', 'backup-verifier', 'windows-event-adapter', 'net-analyzer')

function Get-PackagedChildren {
    Get-Process -Name $processNames -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith("$package\", [StringComparison]::OrdinalIgnoreCase)
    }
}

function Wait-ForCheck([string]$Description, [scriptblock]$Check, [int]$Seconds = 30) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Check) { return }
        Start-Sleep -Milliseconds 250
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out waiting for $Description"
}

function Invoke-ModuleCommand($BaseUrl, $Headers, $Module, $Name, $CommandArgs) {
    $body = @{ name = $Name; args = $CommandArgs } | ConvertTo-Json -Depth 6
    $result = Invoke-RestMethod -NoProxy -Method Post -Uri "$BaseUrl/modules/$Module/command" `
        -Headers $Headers -ContentType 'application/json' -Body $body -TimeoutSec 35
    if (-not $result.ok) { throw "$Module ${Name}: $($result.error)" }
    return $result.data
}

function Test-SecondStage($BaseUrl, $Headers, $Data, $Scan) {
    $snapshot = Invoke-ModuleCommand $BaseUrl $Headers 'proc_scanner' 'proc.compare' @{}
    if ($snapshot.state -ne 'running') { throw 'Expected a background processes comparison' }
    Wait-ForCheck 'first process snapshot with offline signatures' {
        $status = Invoke-ModuleCommand $BaseUrl $Headers 'proc_scanner' 'proc.compare_status' @{}
        if ($status.state -eq 'failed') { throw $status.error }
        $status.state -eq 'finished'
    } 90
    $status = Invoke-ModuleCommand $BaseUrl $Headers 'proc_scanner' 'proc.compare_status' @{}
    if (@($status.report.changes | Where-Object signature).Count -lt 1) { throw 'No offline signature results' }
    $first = Invoke-ModuleCommand $BaseUrl $Headers 'proc_scanner' 'proc.baseline_commit' @{ token = $status.report.token }
    if ($first.active -lt 1) { throw 'Process baseline missing after confirmation' }

    $one = Join-Path $Scan 'profile-one'
    $two = Join-Path $Scan 'profile-two'
    New-Item -ItemType Directory -Path $one,$two | Out-Null
    $file = Join-Path $one 'original.txt'
    Set-Content -LiteralPath $file 'baseline'
    Set-Content -LiteralPath (Join-Path $two 'other.txt') 'second folder'
    $profile = @{ name = 'Smoke profile'; paths = @($one,$two); poll_seconds = 60 }
    $review = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_prepare' $profile
    if ($review.state -ne 'review' -or $review.folders.Count -ne 2) { throw 'Profile review must include two folders' }
    $commit = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_commit' @{ name = $profile.name; token = $review.token }
    $firstVersion = $commit.profiles[0].active
    $second = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_prepare' @{ name = $profile.name; paths = @($one) }
    $null = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_commit' @{ name = $profile.name; token = $second.token }
    $rolled = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_rollback' @{ name = $profile.name; version = $firstVersion }
    if ($rolled.profiles[0].active -ne $firstVersion -or $rolled.profiles[0].versions.Count -ne 2) { throw 'Profile rollback did not activate original version' }
    Set-Content -LiteralPath $file 'changed'
    $check = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_check' @{ name = $profile.name }
    if ($check.changed -ne 1 -or $check.folders.Count -ne 2) { throw 'Rolled-back folders did not participate in the comparison' }
    $null = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_watch' @{ name = $profile.name }
    Wait-ForCheck 'first background integrity pass' {
        $events = Invoke-RestMethod -NoProxy "$BaseUrl/events/recent?limit=500" -Headers $Headers -TimeoutSec 5
        @($events | Where-Object { $_.data.profile -eq $profile.name -and $_.data.background -and $_.data.changed -eq 1 }).Count -gt 0
    } 12
    Set-Content -LiteralPath (Join-Path $two 'other.txt') 'changed in the second folder'
    Wait-ForCheck 'file notification before the polling interval' {
        $events = Invoke-RestMethod -NoProxy "$BaseUrl/events/recent?limit=500" -Headers $Headers -TimeoutSec 5
        @($events | Where-Object { $_.data.profile -eq $profile.name -and $_.data.background -and $_.data.changed -eq 2 }).Count -gt 0
    } 12
    $null = Invoke-RestMethod -NoProxy "$BaseUrl/events" -Method Post -Headers $Headers -ContentType 'application/json' -Body '{"topic":"host.integrity.reconcile","data":{}}' -TimeoutSec 5
    Wait-ForCheck 'integrity reconciliation after a gap' {
        $events = Invoke-RestMethod -NoProxy "$BaseUrl/events/recent?limit=500" -Headers $Headers -TimeoutSec 5
        @($events | Where-Object { $_.data.profile -eq $profile.name -and $_.data.background -and $_.data.reconciled }).Count -gt 0
    } 12
    $null = Invoke-ModuleCommand $BaseUrl $Headers 'integrity_monitor' 'integrity.profile_unwatch' @{ name = $profile.name }

    $inbox = Join-Path $Data 'modules/net_analyzer/inbox'
    New-Item -Force -ItemType Directory -Path $inbox | Out-Null
    $id = 'capture-smokepcapng.pcapng'
    $bytes = [Convert]::FromHexString(
        '0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000' +
        '010000001400000001000000FFFF000014000000' +
        '0600000024000000000000000000000040420F0004000000040000000000000024000000'
    )
    [IO.File]::WriteAllBytes((Join-Path $inbox $id), $bytes)
    foreach ($repeat in @($false, $true)) {
        $null = Invoke-ModuleCommand $BaseUrl $Headers 'net_analyzer' 'net.import' @{ id = $id; repeat = $repeat }
        Wait-ForCheck 'PCAPNG report' {
            $job = Invoke-ModuleCommand $BaseUrl $Headers 'net_analyzer' 'net.status' @{ id = $id }
            if ($job.state -eq 'failed') { throw $job.error }
            if ($job.state -ne 'finished') { return $false }
            if ($job.report.stats.packets -ne 1 -or $job.report.stopped -or $job.report.progress.bytes_read -ne $bytes.Length) {
                throw 'PCAPNG report has incorrect counters'
            }
            return $true
        }
    }

    $log = Invoke-ModuleCommand $BaseUrl $Headers 'log_hunter' 'log.windows_findings' @{}
    if ($null -eq $log.findings) { throw 'Missing durable findings list' }
}

function Test-PortableApp([string]$Executable, [int]$Port, [switch]$NativeWindow) {
    $baseUrl = "http://127.0.0.1:$Port"
    $data = Join-Path $root "data-$Port"
    $scan = Join-Path $root "scan-$Port"
    $exe = Join-Path $package $Executable
    New-Item -ItemType Directory -Path $scan | Out-Null
    $clean = Join-Path $scan 'clean.txt'
    Set-Content -LiteralPath $clean -Value 'hello'

    if ($NativeWindow) {
        # Install the synthetic signature only in the unpacked test copy.
        Copy-Item -LiteralPath $SmokeDb -Destination (Join-Path $package 'db/signatures.db') -Force
        $marker = Join-Path $scan 'marker.txt'
        Set-Content -LiteralPath $marker -Value 'AVSCAN-MONITOR-SMOKE-MARKER-1'
    } else {
        & $exe --check --no-clipboard --data-dir $data --root $scan --port $Port
        if ($LASTEXITCODE -ne 0) { throw 'launcher --check failed' }
    }

    $stdout = Join-Path $root "$Port.out"
    $stderr = Join-Path $root "$Port.err"
    $arguments = @('--no-browser', '--no-clipboard', '--data-dir', "`"$data`"",
        '--root', "`"$scan`"", '--port', "$Port")
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        Wait-ForCheck "$Executable to start its orchestrator" {
            if ($process.HasExited) { throw "$Executable exited with code $($process.ExitCode)" }
            try {
                (Invoke-RestMethod "$baseUrl/health" -TimeoutSec 2).status -eq 'ok'
            } catch {
                $false
            }
        }
        $page = Invoke-WebRequest "$baseUrl/ui" -TimeoutSec 5
        if ($page.StatusCode -ne 200 -or $page.Content -notmatch 'AVScan') { throw 'Invalid panel page' }
        $unauthenticated = Invoke-WebRequest "$baseUrl/modules" -SkipHttpErrorCheck -TimeoutSec 5
        if ($unauthenticated.StatusCode -ne 401) {
            throw "Expected 401 without a token, got $($unauthenticated.StatusCode)"
        }
        $historyDenied = Invoke-WebRequest "$baseUrl/scans/history" -SkipHttpErrorCheck -TimeoutSec 5
        if ($historyDenied.StatusCode -ne 401) { throw 'Scan history answered without a token' }
        $token = (Get-Content -Raw -LiteralPath (Join-Path $data 'token')).Trim()
        $headers = @{ Authorization = "Bearer $token" }
        Wait-ForCheck 'all expected modules to be running' {
            $modules = Invoke-RestMethod "$baseUrl/modules" -Headers $headers -TimeoutSec 5
            $running = @($modules | Where-Object state -eq 'running' | ForEach-Object id | Sort-Object)
            $modules.Count -eq $moduleIds.Count -and ($running -join ',') -ceq ($moduleIds -join ',')
        }
        if (!$NativeWindow) {
            Test-SecondStage $baseUrl $headers $data $scan
        }
        $moduleRows = Invoke-RestMethod "$baseUrl/modules" -Headers $headers -TimeoutSec 5
        $antivirus = $moduleRows | Where-Object id -eq 'antivirus'
        if ($antivirus.scan_roots.Count -ne 1 -or
            [IO.Path]::GetFullPath($antivirus.scan_roots[0]) -ne [IO.Path]::GetFullPath($scan)) {
            throw 'The authenticated API did not report the configured scan scope'
        }

        $cleanReport = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.file' @{ paths = @($clean) }
        if ($cleanReport.state -ne 'finished' -or $cleanReport.scanned -ne 1 -or $cleanReport.partial -ne $false) {
            throw 'The clean scan returned incorrect counters'
        }
        $missing = Join-Path $scan 'missing.txt'
        $partialReport = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.file' @{ paths = @($clean, $missing) }
        if ($partialReport.scanned -ne 1 -or $partialReport.errors -ne 1 -or $partialReport.partial -ne $true) {
            throw 'The mixed scan did not report a partial result'
        }
        $null = Invoke-ModuleCommand $baseUrl $headers 'proc_scanner' 'system.audit' @{ signatures = $false }
        if ($NativeWindow) {
            foreach ($invalid in '{}', '{"scope":"selected","paths":[]}', '{"paths":[null]}', '{"scope":"all","paths":[]}') {
                $body = '{"name":"scan.full","args":' + $invalid + '}'
                $reply = Invoke-RestMethod "$baseUrl/modules/antivirus/command" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 5
                if ($reply.ok) { throw "Expected scope rejection for $invalid" }
            }
            $null = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.full' @{ scope = 'all' }
        }
        Wait-ForCheck 'the expected scan and audit events' {
            $events = Invoke-RestMethod "$baseUrl/events/recent?limit=500" -Headers $headers -TimeoutSec 5
            $cleanResult = $events | Where-Object {
                $_.topic -eq 'antivirus.scan' -and $_.data.status -eq 'clean' -and
                [IO.Path]::GetFileName($_.data.path) -eq 'clean.txt'
            }
            $audit = $events | Where-Object topic -eq 'proc_scanner.report'
            if (-not ($cleanResult -and $audit)) { return $false }
            if (-not $NativeWindow) { return $true }
            $finding = $events | Where-Object {
                $_.topic -eq 'antivirus.threat' -and [IO.Path]::GetFileName($_.data.path) -eq 'marker.txt' -and
                $_.data.severity -eq 'critical' -and $_.data.rule -eq 'AVScan.Smoke.Marker'
            }
            $done = $events | Where-Object {
                $_.topic -eq 'antivirus.scan_done' -and $_.data.state -eq 'finished' -and
                $_.data.scanned -eq 2 -and $_.data.flagged -eq 1 -and $_.data.partial -eq $false
            }
            return [bool]($finding -and $done)
        }

        $scanHistory = Invoke-RestMethod "$baseUrl/scans/history" -Headers $headers -TimeoutSec 5
        $expectedCount = if ($NativeWindow) { 3 } else { 2 }
        if ($scanHistory.version -ne 1 -or $scanHistory.warning -or $scanHistory.scans.Count -ne $expectedCount) {
            throw 'Scan history did not retain the expected terminal reports'
        }
        $record = $scanHistory.scans | Where-Object id -eq $partialReport.id
        if (-not $record -or $record.scope -ne 'selected' -or $record.path_count -ne 2 -or -not $record.partial) {
            throw 'Scan history lost the scope or counters for a partial scan'
        }
        $unique = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.file' @{ paths = @($scan, $clean, $clean) }
        $uniqueCount = if ($NativeWindow) { 2 } else { 1 }
        if ($unique.scanned -ne $uniqueCount -or $unique.path_count -ne 1) {
            throw 'Overlapping scan targets were counted more than once'
        }

        $mixedOverlap = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.full' @{
            scope = 'selected'; paths = @($scan, $clean, $missing, $missing)
        }
        Wait-ForCheck 'missing child retained in scan history' {
            $history = Invoke-RestMethod "$baseUrl/scans/history" -Headers $headers -TimeoutSec 5
            $record = $history.scans | Where-Object id -eq $mixedOverlap.id
            if (-not $record) { return $false }
            if ($record.scanned -ne $uniqueCount -or $record.path_count -ne 2 -or
                $record.errors -ne 1 -or $record.partial -ne $true) {
                throw 'An explicitly selected missing child was lost during deduplication'
            }
            return $true
        }
        $cancelFolder = Join-Path $scan 'cancel'
        New-Item -ItemType Directory -Path $cancelFolder | Out-Null
        foreach ($index in 1..16) {
            $file = [IO.File]::Create((Join-Path $cancelFolder "file-$index.bin"))
            try { $file.SetLength(32MB) } finally { $file.Dispose() }
        }
        $job = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.full' @{ scope = 'selected'
            paths = @($cancelFolder) }
        if ($job.state -ne 'running' -or -not $job.id) { throw 'Background scan did not return a job ID' }
        $null = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.stop' @{ id = $job.id }
        Wait-ForCheck 'stopped scan with partial results' {
            $status = Invoke-ModuleCommand $baseUrl $headers 'antivirus' 'scan.status' @{ id = $job.id }
            if ($status.state -eq 'running') { return $false }
            if ($status.state -ne 'stopped' -or $status.partial -ne $true -or $status.scanned -ge 16) {
                throw 'Stopping a background scan produced a complete result'
            }
            $history = Invoke-RestMethod "$baseUrl/scans/history" -Headers $headers -TimeoutSec 5
            return [bool]($history.scans | Where-Object { $_.id -eq $job.id -and $_.partial })
        }
        Remove-Item -LiteralPath $cancelFolder -Recurse -Force

        $integrity = Join-Path $scan 'integrity'
        $backup = Join-Path $scan 'backup'
        New-Item -ItemType Directory -Path $integrity, $backup | Out-Null
        $tracked = Join-Path $integrity 'tracked.txt'
        $backupFile = Join-Path $backup 'backup.txt'
        Set-Content -LiteralPath $tracked -Value 'original'
        Set-Content -LiteralPath $backupFile -Value 'recover me'
        $targets = @{ paths = @($integrity) }
        $baseline = Invoke-ModuleCommand $baseUrl $headers 'integrity_monitor' 'integrity.baseline' $targets
        if ($baseline.state -ne 'captured' -or $baseline.files -ne 1) { throw 'Integrity baseline was not recorded' }
        Set-Content -LiteralPath $tracked -Value 'modified'
        Set-Content -LiteralPath (Join-Path $integrity 'new.txt') -Value 'new'
        $difference = Invoke-ModuleCommand $baseUrl $headers 'integrity_monitor' 'integrity.check' $targets
        if ($difference.state -ne 'differences' -or $difference.changed -ne 1 -or $difference.added -ne 1) {
            throw 'Integrity check did not report added and changed files'
        }

        $backupTargets = @{ paths = @($backup) }
        foreach ($command in 'backup.catalog_background', 'backup.verify_background') {
            $job = Invoke-ModuleCommand $baseUrl $headers 'backup_verifier' $command $backupTargets
            if ($job.state -ne 'running' -or -not $job.job_id) { throw 'Backup job did not return an ID' }
            $expected = if ($command -eq 'backup.catalog_background') { 'captured' } else { 'verified' }
            Wait-ForCheck "$command to finish" {
                $status = Invoke-ModuleCommand $baseUrl $headers 'backup_verifier' 'backup.status' @{}
                if ($status.job_id -ne $job.job_id -or $status.state -eq 'running') { return $false }
                if ($status.state -ne $expected) {
                    throw "Background backup job failed: $($status | ConvertTo-Json -Compress)"
                }
                return $true
            }
        }
        $sample = Invoke-ModuleCommand $baseUrl $headers 'backup_verifier' 'backup.restore_sample' $backupTargets
        if ($sample.state -ne 'restored' -or $sample.files.Count -ne 1 -or
            (Get-Content -Raw -LiteralPath (Join-Path $sample.destination 'sample-1.bin')).Trim() -ne 'recover me') {
            throw 'Backup verification or sample restore failed'
        }
        Set-Content -LiteralPath $backupFile -Value 'modified backup'
        $recheck = Invoke-ModuleCommand $baseUrl $headers 'backup_verifier' 'backup.verify' $backupTargets
        if ($recheck.state -ne 'differences' -or $recheck.changed -ne 1) {
            throw 'Backup verifier accepted a modified file'
        }

        Wait-ForCheck 'Windows adapter to report its three channels' {
            try {
                $logs = Invoke-ModuleCommand $baseUrl $headers 'windows_event_adapter' 'winlog.collect' @{}
            } catch {
                if ($_.Exception.Message -like '*operation in progress*') { return $false }
                throw
            }
            $errors = @($logs.channels | Where-Object { .error -and !(.channel -eq 'Security' -and .access_denied) })
            if ($errors.Count -gt 0) { throw ($errors | ConvertTo-Json -Compress) }
            $readChannels = @($logs.channels | ForEach-Object channel | Sort-Object)
            if (($readChannels -join ',') -cne 'Application,Security,System') { throw 'Windows adapter lost a configured channel' }
            $checkpoints = Join-Path $data 'modules/windows_event_adapter/checkpoints.json'
            if (-not (Test-Path -LiteralPath $checkpoints)) { return $false }
            $events = Invoke-RestMethod "$baseUrl/events/recent?limit=500" -Headers $headers -TimeoutSec 5
            $batches = @($events | Where-Object {
                $_.source -eq 'windows_event_adapter' -and $_.topic -eq 'windows_event_adapter.batch' -and
                $_.data.records.Count -gt 0
            })
            return $batches.Count -gt 0
        }

        if ($NativeWindow) {
            $provider = "AVScanCi-$([guid]::NewGuid().ToString('N'))"
            foreach ($eventId in 201..344) {
                $message = & eventcreate.exe /L APPLICATION /SO $provider /T INFORMATION /ID $eventId /D 'AVScan portable smoke event'
                if ($LASTEXITCODE -ne 0) { throw "Could not write Windows test event ${eventId}: $message" }
            }
            Wait-ForCheck 'Windows adapter to deliver 144 log records in multiple batches' {
                try {
                    $null = Invoke-ModuleCommand $baseUrl $headers 'windows_event_adapter' 'winlog.collect' @{}
                } catch {
                    if ($_.Exception.Message -like '*operation in progress*') { return $false }
                    throw
                }
                $events = Invoke-RestMethod "$baseUrl/events/recent?limit=500" -Headers $headers -TimeoutSec 5
                $batches = @($events | Where-Object {
                    $_.topic -eq 'windows_event_adapter.batch' -and $_.data.channel -eq 'Application'
                })
                $found = @($batches | ForEach-Object { $_.data.records } | Where-Object provider -eq $provider |
                    ForEach-Object event_id | Sort-Object -Unique)
                $acks = @($events | Where-Object topic -eq 'log_hunter.windows_ack' | ForEach-Object { $_.data.batch_id })
                $matched = @($batches | Where-Object { $_.data.batch_id -in $acks -and
                    @($_.data.records | Where-Object provider -eq $provider).Count -gt 0 })
                return $found.Count -eq 144 -and $matched.Count -ge 3
            }
        }

        if ($NativeWindow) {
            $full = $scanHistory.scans | Where-Object command -eq 'scan.full'
            if (-not $full -or $full.scope -ne 'all' -or $full.path_count -ne 1 -or $full.flagged -ne 1) {
                throw 'Scan history lost the explicit all-roots scope'
            }
            $childNames = Get-PackagedChildren | ForEach-Object ProcessName | Sort-Object
            if (($childNames -join ',') -cne (($processNames | Sort-Object) -join ',')) {
                throw "Could not identify all AVScan child processes: $($childNames -join ', ')"
            }
            Wait-ForCheck 'the AVScan window to become available' {
                $process.Refresh()
                $process.MainWindowHandle -ne [IntPtr]::Zero
            }
            if (-not $process.CloseMainWindow()) { throw 'Could not close the AVScan window' }
            if (-not $process.WaitForExit(20000) -or $process.ExitCode -ne 0) {
                throw 'The AVScan window did not exit cleanly'
            }
            Wait-ForCheck 'AVScan child processes to exit after closing the window' {
                @(Get-PackagedChildren).Count -eq 0
            }
        }
        Write-Host "PASS $Executable"
    } finally {
        if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
        Get-PackagedChildren | Stop-Process -Force -ErrorAction SilentlyContinue
        Get-Content -LiteralPath $stdout, $stderr, (Join-Path $data 'orchestrator.log') -ErrorAction SilentlyContinue
    }
}

try {
    Expand-Archive -LiteralPath $Archive -DestinationPath $root
    Test-PortableApp 'avscan-launcher.exe' 18787
    Test-PortableApp 'avscan-app.exe' 18788 -NativeWindow
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
