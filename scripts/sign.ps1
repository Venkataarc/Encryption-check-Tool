param(
    [Parameter(Mandatory=$true)]
    [string]$PfxPath,
    [Parameter(Mandatory=$true)]
    [string]$PfxPassword,
    [string]$ExePath = "Encryption check Tool\bin\Release\net8.0-windows\win-x64\publish\Encryption check Tool.exe",
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

if (-not (Test-Path $PfxPath)) {
    Write-Error "PFX not found: $PfxPath"
    exit 1
}

if (-not (Test-Path $ExePath)) {
    Write-Error "Executable not found: $ExePath"
    exit 1
}

# Find signtool
$signTool = "C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe"
if (-not (Test-Path $signTool)) {
    Write-Error "signtool.exe not found. Install Windows SDK or update path in this script."
    exit 1
}

& "$signTool" sign /f "$PfxPath" /p "$PfxPassword" /fd SHA256 /tr $TimestampUrl /td SHA256 "$ExePath"
if ($LASTEXITCODE -ne 0) { Write-Error "Signing failed"; exit $LASTEXITCODE }
Write-Host "Signed: $ExePath"