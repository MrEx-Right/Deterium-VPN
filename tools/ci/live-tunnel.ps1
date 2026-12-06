# Helpers for the CI workflows that need a real tunnel. Dot-source it:
#
#   . ./tools/ci/live-tunnel.ps1
#
# They drive the ignored `hold_tunnel_open` test in
# crates/deterium-engine/tests/live_tunnel.rs, which brings a tunnel up, says
# "ready" through a file, and stays up until a `done` file appears.

$ErrorActionPreference = "Stop"

# Where the compiled `live_tunnel` test binary is. Cargo is asked for the path
# instead of scanning target\debug\deps, because cargo knows where it put the
# binary even on a build that had nothing to do, while the scan quietly comes up
# empty when a restored build cache has left the directory without it. The scan
# could also hand back a binary left over from an older commit, which would run
# the tests against the wrong code without saying so.
function Get-LiveTestExe {
    $exe = Build-LiveTestExe
    if (-not $exe) {
        # Cargo can call the test up to date while its binary is gone: that is
        # what a cache that keeps fingerprints but drops binaries leaves behind.
        # Clearing the crate makes the next build link it for real.
        Write-Host "cargo reports the live_tunnel binary as built but it is not on disk; rebuilding deterium-engine"
        & cargo clean -p deterium-engine
        if ($LASTEXITCODE -ne 0) { throw "cargo clean -p deterium-engine failed (exit $LASTEXITCODE)" }
        $exe = Build-LiveTestExe
    }
    if (-not $exe) { throw "live_tunnel test binary still missing after a clean rebuild of deterium-engine" }
    return $exe
}

# Builds the test if it needs building, then returns its path. $null when cargo
# named no binary, or named one that is not on disk.
function Build-LiveTestExe {
    $lines = & cargo test -p deterium-engine --test live_tunnel --no-run --message-format=json
    if ($LASTEXITCODE -ne 0) { throw "cargo test -p deterium-engine --test live_tunnel --no-run failed (exit $LASTEXITCODE)" }
    $exe = $null
    foreach ($line in $lines) {
        if ($line -isnot [string] -or -not $line.StartsWith("{")) { continue }
        $msg = $line | ConvertFrom-Json
        if ($msg.reason -eq "compiler-artifact" -and $msg.executable -and $msg.target.name -eq "live_tunnel") {
            $exe = $msg.executable
        }
    }
    if ($exe -and (Test-Path $exe)) { return $exe }
    return $null
}

function Get-Trace([string]$Url) {
    # Cloudflare's trace page lists, among others, ip= and warp=on|off.
    $text = & curl.exe -sS --max-time 20 $Url
    if ($LASTEXITCODE -ne 0) { throw "curl $Url failed (exit $LASTEXITCODE)" }
    $trace = @{}
    foreach ($line in ($text -split "`n")) {
        if ($line -match '^([A-Za-z_]+)=(.*)$') { $trace[$Matches[1]] = $Matches[2].Trim() }
    }
    return $trace
}

function Start-Hold([string]$Profile, [string]$Dir) {
    if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
    New-Item -ItemType Directory -Force $Dir | Out-Null
    $env:DETERIUM_LIVE_PROFILE = (Resolve-Path $Profile).Path
    $env:DETERIUM_LIVE_DIR = (Resolve-Path $Dir).Path
    $log = Join-Path $Dir "test.log"
    $proc = Start-Process -FilePath (Get-LiveTestExe) `
        -ArgumentList "hold_tunnel_open", "--ignored", "--nocapture", "--exact" `
        -PassThru -NoNewWindow -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $proc.Handle   # without this PowerShell can't read ExitCode later
    return $proc
}

function Wait-Ready($Proc, [string]$Dir, [int]$TimeoutSec = 120) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path (Join-Path $Dir "ready")) {
            # The test's output goes to a file; pass its warnings (a retried
            # connection) on to the runner so they show in the run summary.
            Get-Content (Join-Path $Dir "test.log") -ErrorAction SilentlyContinue |
                Where-Object { $_ -like "::warning::*" } | ForEach-Object { Write-Host $_ }
            return
        }
        if (Test-Path (Join-Path $Dir "failed")) {
            throw "the tunnel did not come up:`n$(Get-Content (Join-Path $Dir 'failed') -Raw)"
        }
        if ($Proc.HasExited) {
            throw "the test process exited early (code $($Proc.ExitCode)):`n$(Get-Content (Join-Path $Dir 'test.log') -Raw)`n$(Get-Content (Join-Path $Dir 'test.log.err') -Raw)"
        }
        Start-Sleep -Milliseconds 500
    }
    throw "timed out after $TimeoutSec s waiting for the tunnel"
}

# Asks the test to disconnect, and waits until it has done so cleanly.
function Stop-Hold($Proc, [string]$Dir, [int]$TimeoutSec = 60) {
    Set-Content -Path (Join-Path $Dir "done") -Value "done"
    if (-not $Proc.WaitForExit($TimeoutSec * 1000)) {
        $Proc.Kill()
        throw "the tunnel did not disconnect within $TimeoutSec s"
    }
    if ($Proc.ExitCode -ne 0) { throw "the test failed during disconnect (exit $($Proc.ExitCode))" }
    if (-not (Test-Path (Join-Path $Dir "disconnected"))) { throw "no clean-disconnect marker was written" }
    return (Get-Content (Join-Path $Dir "disconnected") -Raw)
}

# Takes network snapshots until one is identical to $Before. Windows removes
# the adapter and its routes a moment after the process has let go of them, so
# one snapshot taken the instant after "disconnected" can still show them; a
# real leftover is still there after $TimeoutSec seconds and fails. Returns
# $null when the network matched, otherwise the description of the difference.
function Wait-NetworkRestored([string]$Before, [string]$AfterFile, [int]$TimeoutSec = 20) {
    $started = Get-Date
    $deadline = $started.AddSeconds($TimeoutSec)
    while ($true) {
        & ./tools/ci/net-snapshot.ps1 -Out $AfterFile *> $null
        $report = & ./tools/ci/net-snapshot.ps1 -Before $Before -After $AfterFile *>&1 | Out-String
        if ($LASTEXITCODE -eq 0) {
            $waited = [int]((Get-Date) - $started).TotalSeconds
            Write-Host "network identical to the snapshot (after $waited s)"
            return $null
        }
        if ((Get-Date) -gt $deadline) { return $report.Trim() }
        Start-Sleep -Seconds 1
    }
}

# Simulates a crash: the process dies without disconnecting.
function Kill-Hold($Proc) {
    if (-not $Proc.HasExited) { $Proc.Kill(); $Proc.WaitForExit(15000) | Out-Null }
}

function Run-Recovery {
    # If an earlier step failed before the test was built, no tunnel was ever
    # brought up, so there is nothing to put back (and the real error is above).
    if (-not (Get-ChildItem -Path "target\debug\deps" -Filter "live_tunnel-*.exe" -ErrorAction SilentlyContinue)) {
        Write-Host "no live_tunnel test binary was built; nothing to recover"
        return
    }
    $exe = Get-LiveTestExe
    & $exe "recover_after_crash" "--ignored" "--nocapture" "--exact"
    if ($LASTEXITCODE -ne 0) { throw "recover_after_crash failed (exit $LASTEXITCODE)" }
}

# The adapter the Deterium tunnel created. The app names its WireGuard adapter
# "Deterium" (OpenVPN's is "Deterium OpenVPN"), so look for it by name: its
# driver description and link state vary between machines (on GitHub's runners
# a lookup by "Wintun" and status "Up" found nothing even though the route to
# the tunnel pointed at it).
function Get-TunnelAdapterAlias {
    $adapter = Get-NetAdapter -Name "Deterium" -IncludeHidden -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $adapter) { return $null }
    return $adapter.InterfaceAlias
}

# Which interface Windows would use to reach an address.
function Get-EgressAlias([string]$Address) {
    $route = Find-NetRoute -RemoteIPAddress $Address -ErrorAction Stop |
        Where-Object { $_.InterfaceAlias } | Select-Object -First 1
    return $route.InterfaceAlias
}
