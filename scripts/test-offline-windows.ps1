#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Archive,
    [string]$Package = $PSScriptRoot,
    [string]$WorkDirectory = $env:TEMP
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

$work = Join-Path ([IO.Path]::GetFullPath($WorkDirectory)) ('avscan-offline-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Write-Host "Test profile: $work"
if ($Archive) {
    $unpacked = Join-Path $work 'unpacked'
    Expand-Archive -LiteralPath (Resolve-Path -LiteralPath $Archive).Path -DestinationPath $unpacked
    $Package = Join-Path $unpacked 'AVScan'
}
$Package = (Resolve-Path -LiteralPath $Package).Path
$scan = Join-Path $work 'test-files'
$moduleState = Join-Path $work 'modules'
New-Item -ItemType Directory -Path $scan, $moduleState | Out-Null
$plain = Join-Path $scan 'ordinary.txt'
Set-Content -LiteralPath $plain -Value 'AVScan offline test data'

$moduleBins = [ordered]@{
    antivirus = 'avscan-module'
    backup_verifier = 'backup-verifier'
    integrity_monitor = 'integrity-monitor'
    log_hunter = 'log-hunter'
    net_analyzer = 'net-analyzer'
    proc_scanner = 'proc-scanner'
    vuln_scanner = 'vuln-scanner'
    windows_event_adapter = 'windows-event-adapter'
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
$base = "http://127.0.0.1:$port"
$key = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($key) } finally { $rng.Dispose() }
$token = [BitConverter]::ToString($key).Replace('-', '')

$modules = foreach ($id in $moduleBins.Keys) {
    $config = @{ state_dir = (Join-Path $moduleState $id); command_roots = @($scan) }
    if ($id -eq 'log_hunter') { $config.paths = @() }
    if ($id -eq 'windows_event_adapter') { $config.poll_seconds = 0 }
    $binary = Join-Path $Package ('bin/' + $moduleBins[$id] + '.exe')
    $manifest = Join-Path $Package "manifests/$id.json"
    foreach ($path in $binary, $manifest) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing packaged file: $path" }
    }
    @{ binary = $binary; manifest = $manifest; config = $config }
}
$configFile = Join-Path $work 'orchestrator.json'
$settings = @{ listen = "127.0.0.1:$port"; modules = @($modules) } | ConvertTo-Json -Depth 9
[IO.File]::WriteAllText($configFile, $settings, [Text.UTF8Encoding]::new($false))

$handler = [Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(35)

function Request-Local([string]$Path, [string]$Method = 'GET', $Body = $null, [switch]$Anonymous) {
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), "$base$Path")
    $response = $null
    try {
        if (!$Anonymous) { $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token) }
        if ($null -ne $Body) {
            $request.Content = [Net.Http.StringContent]::new(($Body | ConvertTo-Json -Depth 12 -Compress), [Text.Encoding]::UTF8, 'application/json')
        }
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $value = if ($text) { $text | ConvertFrom-Json }
        @{ status = [int]$response.StatusCode; data = $value }
    } finally {
        if ($response) { $response.Dispose() }
        $request.Dispose()
    }
}

function Module-Command([string]$Module, [string]$Command, [hashtable]$Arguments = @{}) {
    $reply = Request-Local "/modules/$Module/command" 'POST' @{ name = $Command; args = $Arguments }
    if ($reply.status -ne 200 -or !$reply.data.ok) { throw "$Module $Command ($($reply.status)): $($reply.data.error)" }
    $reply.data.data
}

function Await-Result([string]$Description, [scriptblock]$Probe, [int]$Seconds = 25) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $result = & $Probe
        if ($result) { return $result }
        Start-Sleep -Milliseconds 100
    } while ($wait.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timeout: $Description"
}

function Start-Host {
    $executable = Join-Path $Package 'bin/orchestrator.exe'
    $start = [Diagnostics.ProcessStartInfo]::new($executable)
    $start.Arguments = '--config "' + $configFile + '" serve'
    $start.WorkingDirectory = $Package
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.EnvironmentVariables['AVSCAN_TOKEN'] = $token
    $start.EnvironmentVariables['RUST_LOG'] = 'warn'
    [Diagnostics.Process]::Start($start)
}

function Wait-Host($Process) {
    $null = Await-Result 'eight running modules' {
        if ($Process.HasExited) { throw "Test orchestrator stopped with exit code $($Process.ExitCode)" }
        try {
            $status = Request-Local '/modules'
            @($status.data | Where-Object state -eq 'running').Count -eq $moduleBins.Count
        } catch { $false }
    }
}

function Stop-Host($Process) {
    if (!$Process) { return }
    if (!$Process.HasExited) {
        foreach ($id in $moduleBins.Keys) {
            try { $null = Request-Local "/modules/$id/stop" 'POST' } catch {}
        }
        if (!$Process.HasExited) { $Process.Kill() }
        $null = $Process.WaitForExit(5000)
    }
    $Process.Dispose()
}

function Scan-Report([string]$Id) {
    (Request-Local '/scans/history').data.scans | Where-Object id -eq $Id | Select-Object -First 1
}

$server = $null
try {
    $server = Start-Host
    Wait-Host $server
    if ((Request-Local '/modules' -Anonymous).status -ne 401) { throw 'The module API accepted an unauthenticated request.' }
    Write-Host 'PASS 8 modules and local API authentication'

    $ready = Module-Command antivirus scan.file @{ paths = @($plain) }
    if ($ready.scanned -ne 1 -or $ready.errors -ne 0) { throw 'Antivirus could not read the fixture.' }
    $null = Await-Result 'saved antivirus report' { Scan-Report $ready.id }
    $large = Join-Path $scan 'cancel'
    New-Item -ItemType Directory -Path $large | Out-Null
    foreach ($index in 1..16) {
        $file = [IO.File]::Create((Join-Path $large "sample-$index.bin"))
        try { $file.SetLength(8MB) } finally { $file.Dispose() }
    }
    $job = Module-Command antivirus scan.full @{ scope = 'selected'; paths = @($large) }
    $null = Module-Command antivirus scan.stop @{ id = $job.id }
    $stopped = Await-Result 'partial report after cancellation' { Scan-Report $job.id }
    if ($stopped.state -ne 'stopped' -or !$stopped.partial) { throw 'Cancellation is missing from history.' }

    $review = Module-Command integrity_monitor integrity.profile_prepare @{ name = 'Offline test'; paths = @($scan) }
    $saved = Module-Command integrity_monitor integrity.profile_commit @{ name = 'Offline test'; token = $review.token }
    $activeBaseline = $saved.profiles[0].active
    $backup = Module-Command backup_verifier backup.catalog_background @{ paths = @($scan) }
    $catalog = Await-Result 'backup catalogue' {
        $state = Module-Command backup_verifier backup.status
        if ($state.job_id -eq $backup.job_id -and $state.state -ne 'running') { $state }
    }
    if ($catalog.state -ne 'captured') { throw 'Backup catalogue was not saved.' }
    Stop-Host $server
    $server = $null

    # Seed the durable state left by a crash. This exercises the next startup
    # without racing the file scanner on different hardware.
    $utf8 = [Text.UTF8Encoding]::new($false)
    $interruptedId = '9999999999999-1-1'
    $checkpoint = @{
        state = 'interrupted'; id = $interruptedId; started_at = '2026-01-01T10:00:00Z'
        command = 'scan.full'; scope = 'selected'; path_count = 1; paths = @($scan)
        scanned = 7; flagged = 0; skipped = 0; errors = 0; seconds = 2
        partial = $true; truncated = $false; retry_paths_incomplete = $true
    }
    [IO.File]::WriteAllText((Join-Path $work "scan-history/$interruptedId.active"), ($checkpoint | ConvertTo-Json -Depth 9), $utf8)
    $backupStatusPath = Join-Path $moduleState 'backup_verifier/backup-status.json'
    $persisted = Get-Content -LiteralPath $backupStatusPath -Raw | ConvertFrom-Json
    if ($persisted.job_id -ne $backup.job_id -or $persisted.state -ne 'captured') { throw 'Terminal backup status was not saved.' }
    $ongoing = @{
        state = 'running'; job_id = 'interrupted-test'; checked = 7; root = $scan
        operation = @{ command = 'backup.test_background'; args = @{ paths = @($scan) } }
    }
    [IO.File]::WriteAllText($backupStatusPath, ($ongoing | ConvertTo-Json -Depth 9), $utf8)

    $server = Start-Host
    Wait-Host $server
    if (!(Scan-Report $ready.id) -or (Scan-Report $job.id).state -ne 'stopped') { throw 'Antivirus history changed after restart.' }
    $recoveredScan = Scan-Report $interruptedId
    if ($recoveredScan.state -ne 'interrupted' -or $recoveredScan.scanned -ne 7 -or !$recoveredScan.partial) {
        throw 'Interrupted antivirus counters were not recovered.'
    }
    $recoveredBackup = Module-Command backup_verifier backup.status
    if ($recoveredBackup.state -ne 'interrupted' -or $recoveredBackup.checked -ne 7 -or !$recoveredBackup.resumable) {
        throw 'Interrupted backup status was not recovered.'
    }
    $retained = Module-Command integrity_monitor integrity.profiles
    if ($retained.profiles[0].active -ne $activeBaseline -or $retained.profiles[0].watching) { throw 'Incorrect integrity profile after restart.' }
    Set-Content -LiteralPath $plain -Value 'Changed after restart'
    $comparison = Module-Command integrity_monitor integrity.profile_check @{ name = 'Offline test' }
    if ($comparison.changed -ne 1) { throw 'The reloaded integrity profile missed a changed file.' }
    $backup = Module-Command backup_verifier backup.resume @{ job_id = $recoveredBackup.job_id }
    $comparison = Await-Result 'backup differences after restart' {
        $state = Module-Command backup_verifier backup.status
        if ($state.job_id -eq $backup.job_id -and $state.state -ne 'running') { $state }
    }
    if ($comparison.state -ne 'differences' -or $comparison.sampled_files) { throw 'Restore continued after a mismatch.' }
    Write-Host 'PASS cancellation, interrupted check recovery, manual backup resume and integrity profiles'

    $capture = 'capture-offlinetest.pcapng'
    $inbox = Join-Path $moduleState 'net_analyzer/inbox'
    New-Item -ItemType Directory -Path $inbox | Out-Null
    $hex = '0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000' +
           '010000001400000001000000FFFF000014000000' +
           '0600000024000000000000000000000040420F0004000000040000000000000024000000'
    $bytes = New-Object byte[] ($hex.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) { $bytes[$index] = [Convert]::ToByte($hex.Substring(2 * $index, 2), 16) }
    [IO.File]::WriteAllBytes((Join-Path $inbox $capture), $bytes)
    $null = Module-Command net_analyzer net.import @{ id = $capture }
    $report = Await-Result 'PCAPNG report' {
        $state = Module-Command net_analyzer net.status @{ id = $capture }
        if ($state.state -ne 'running') { $state }
    }
    if ($report.state -ne 'finished' -or $report.report.stopped -or $report.report.stats.packets -ne 1) { throw 'PCAPNG processing failed.' }
    $broken = 'capture-incomplete.pcapng'
    [IO.File]::WriteAllBytes((Join-Path $inbox $broken), [byte[]]$bytes[0..($bytes.Length - 2)])
    $null = Module-Command net_analyzer net.import @{ id = $broken }
    $report = Await-Result 'truncated PCAPNG report' {
        $state = Module-Command net_analyzer net.status @{ id = $broken }
        if ($state.state -ne 'running') { $state }
    }
    if ($report.report.stopped -ne 'invalid_capture') { throw 'A broken capture was not reported as incomplete.' }
    $path = Join-Path $scan 'auth-example.log'
    1..5 | ForEach-Object { "Nov 25 14:02:0${_} fixture sshd[7]: Failed password for demo from 203.0.113.5 port 22 ssh2" } |
        Set-Content -LiteralPath $path -Encoding ascii
    $logs = Module-Command log_hunter log.hunt @{ paths = @($path) }
    if ($logs.alerts -ne 1) { throw 'The imported text log was not detected.' }
    $windows = Module-Command windows_event_adapter winlog.collect
    if (@($windows.channels).Count -ne 3) { throw 'A Windows journal is absent from the report.' }
    foreach ($channel in $windows.channels) {
        if ($channel.error -and !($channel.channel -eq 'Security' -and $channel.access_denied)) {
            throw "$($channel.channel): $($channel.error)"
        }
    }
    $snapshot = Module-Command proc_scanner system.audit @{ signatures = $false }
    if ($snapshot.entries -lt 1) { throw 'Process audit returned no entries.' }
    $npm = Join-Path $work 'offline-osv/npm'
    New-Item -ItemType Directory -Path $npm -Force | Out-Null
    $advisory = Join-Path $work 'OSV-AVSCAN-TEST.json'
    $sample = @{
        id = 'OSV-AVSCAN-TEST'; modified = '2026-01-01T00:00:00Z'; summary = 'Synthetic package advisory'
        affected = @(@{ package = @{ ecosystem = 'npm'; name = 'avscan-ordinary-fixture' }
            ranges = @(@{ type = 'SEMVER'; events = @(@{ introduced = '0' }, @{ fixed = '2.0.0' }) }) })
    }
    [IO.File]::WriteAllText($advisory, ($sample | ConvertTo-Json -Depth 12), $utf8)
    Compress-Archive -LiteralPath $advisory -DestinationPath (Join-Path $npm 'all.zip')
    $lock = Join-Path $scan 'package-lock.json'
    [IO.File]::WriteAllText($lock, '{"lockfileVersion":3,"packages":{"node_modules/avscan-ordinary-fixture":{"version":"1.0.0"}}}', $utf8)
    $osvPath = Split-Path $npm -Parent
    $null = Module-Command vuln_scanner vuln.prepare_osv @{ osv_directory = $osvPath }
    $null = Await-Result 'local OSV index' {
        $state = Module-Command vuln_scanner vuln.osv_status
        if ($state.state -eq 'prepared') { $state }
    }
    $files = Module-Command vuln_scanner vuln.scan_files @{ paths = @($lock); osv_directory = $osvPath }
    if (!($files.findings | Where-Object {
        $_.dependency.advisory_id -eq 'OSV-AVSCAN-TEST' -and $_.dependency.fixed_version -eq '2.0.0'
    })) { throw 'The local advisory was not matched.' }
    Write-Host 'PASS PCAPNG and truncated capture, Windows and imported logs, processes and offline OSV'
} finally {
    Stop-Host $server
    $client.Dispose()
}
