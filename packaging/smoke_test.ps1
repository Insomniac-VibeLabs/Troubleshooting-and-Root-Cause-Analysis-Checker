# Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
# SPDX-License-Identifier: MIT

param(
    [Parameter(Mandatory = $true)]
    [string]$Program
)

$ErrorActionPreference = "Stop"
$FullProgram = (Resolve-Path $Program).Path
$Work = Join-Path $env:TEMP ("tarcac-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Work | Out-Null

try {
    $Bin = Join-Path $Work "TARCAC.exe"
    Copy-Item $FullProgram $Bin

    $Sample = Join-Path $Work "sample.log"
    @"
2026-12-31T10:00:01Z ERROR kernel: Out of memory: Killed process 999 (app)
2026-12-31T10:00:02Z ERROR nginx: 502 Bad Gateway
"@ | Set-Content -Path $Sample -Encoding UTF8

    $SelfProc = Start-Process -FilePath $Bin -ArgumentList @("selftest") -Wait -PassThru -NoNewWindow
    if ($SelfProc.ExitCode -ne 0) {
        throw "TARCAC.exe selftest exited with code $($SelfProc.ExitCode)"
    }

    $Report = Join-Path $Work "report.md"
    $Diag = Join-Path $Work "diag.txt"
    $proc = Start-Process -FilePath $Bin -ArgumentList @("--diagnostic-log", $Diag, "analyze", $Sample, "--out", $Report) -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0) {
        throw "TARCAC.exe analyze exited with code $($proc.ExitCode)"
    }
    $content = Get-Content -Path $Report -Raw
    if ($content -notmatch "SYS-OOM") {
        throw "Expected SYS-OOM finding in smoke-test report"
    }
    if (-not (Test-Path $Diag)) {
        throw "Expected diagnostic log file to be written"
    }
    Write-Host "Windows portable smoke test passed."
} finally {
    Remove-Item -Path $Work -Recurse -Force -ErrorAction SilentlyContinue
}
