# THE GUARD Phase 4C: run a separately pinned CICFlowMeter V4 on an
# authorized OFFLINE classic PCAP. Never captures the network or calls ML.
# Usage from project root:
# powershell -ExecutionPolicy Bypass -File .\scripts\run_pinned_cicflowmeter.ps1 -PcapPath .\synthetic_guard_capture.pcap
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PcapPath,
    [string]$ExtractorDir = "$env:USERPROFILE\THE_GUARD_reference\extractor_builds\CICFlowMeter",
    [string]$OutputDir = "",
    [switch]$AllowLargeCapture
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$pin = "98a5ebad0df579cc8b43eedd3421b3ae87699901"
$cfm = (Resolve-Path -LiteralPath $ExtractorDir).Path
$pcap = (Resolve-Path -LiteralPath $PcapPath).Path
if (-not $pcap.ToLowerInvariant().EndsWith(".pcap")) {
    throw "Only an authorized, existing, offline .pcap is allowed"
}
$bytes = (Get-Item -LiteralPath $pcap).Length
if (-not $AllowLargeCapture -and $bytes -gt 100MB) {
    throw "Capture exceeds the 100 MiB default guard. Use -AllowLargeCapture only for an authorized reference PCAP."
}
$head = (& git -C $cfm rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -ne $pin) {
    throw "Unpinned extractor source; expected $pin; observed $head"
}
$changes = @(& git -C $cfm status --porcelain --untracked-files=no)
if ($LASTEXITCODE -ne 0 -or ($changes | Where-Object { $_ })) {
    throw "Extractor has modified tracked source; use a clean pinned checkout"
}
$gradle = Join-Path $cfm "gradlew.bat"
$native = Join-Path $cfm "jnetpcap\win\jnetpcap-1.4.r1425\jnetpcap.dll"
if (-not (Test-Path -LiteralPath $gradle) -or -not (Test-Path -LiteralPath $native)) {
    throw "Gradle wrapper or pinned Windows jnetpcap native library is missing"
}
if (-not $env:JAVA_HOME -or -not (Test-Path (Join-Path $env:JAVA_HOME "bin\javac.exe"))) {
    $jdk = Get-ChildItem "C:\Program Files\Eclipse Adoptium" -Directory -Filter "jdk-8*" -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "bin\javac.exe") } | Select-Object -First 1
    if (-not $jdk) { throw "Java 8 JDK not found; set JAVA_HOME to Temurin 8" }
    $env:JAVA_HOME = $jdk.FullName
}
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
if (-not $OutputDir) {
    $OutputDir = Join-Path $env:USERPROFILE ("THE_GUARD_reference\cfm_v4_" + (Get-Date -Format "yyyyMMdd_HHmmss"))
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$output = (Resolve-Path -LiteralPath $OutputDir).Path
if ((Get-ChildItem -LiteralPath $output -Force | Select-Object -First 1)) {
    throw "Output directory must be empty to avoid overwriting existing evidence"
}
# ASCII avoids the UTF-8 BOM used by Windows PowerShell 5.1.
$init = Join-Path $env:TEMP ("guard_cfm_" + [guid]::NewGuid().ToString("N") + ".gradle")
$script = @'
gradle.projectsEvaluated {
    gradle.rootProject.tasks.getByName('exeCMD').args(
        gradle.rootProject.property('pcapFile').toString(),
        gradle.rootProject.property('outputDir').toString()
    )
}
'@
[System.IO.File]::WriteAllText($init, $script, [System.Text.Encoding]::ASCII)
Write-Host "PINNED EXTRACTOR $pin"
Write-Host "OFFLINE PCAP $pcap"
Write-Host "RESULT DIRECTORY $output"
try {
    Push-Location $cfm
    try {
        & $gradle -I $init exeCMD "-PpcapFile=$pcap" "-PoutputDir=$output"
        if ($LASTEXITCODE -ne 0) { throw "CICFlowMeter exeCMD exited with code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item -LiteralPath $init -Force -ErrorAction SilentlyContinue
}
$csvs = @(Get-ChildItem -LiteralPath $output -File -Filter "*.csv")
if ($csvs.Count -lt 1) { throw "No flow CSV was generated; extraction is unverified" }
foreach ($file in $csvs) {
    Write-Host "GENERATED CSV: $($file.FullName)"
    Write-Host "CSV SHA-256: $((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)"
}
Write-Host "RAW PCAP MODEL INFERENCE REMAINS BLOCKED: this only demonstrates a pinned V4 extraction run."
