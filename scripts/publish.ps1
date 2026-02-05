param(
    [string]$Configuration = 'Release',
    [string[]]$Runtimes = @('win-x64')
)

$proj = "Encryption check Tool\Encryption check Tool.csproj"

foreach ($rid in $Runtimes) {
    Write-Host "Publishing for $rid ($Configuration)..."
    dotnet publish $proj -c $Configuration -r $rid --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Publish failed for $rid"
        exit $LASTEXITCODE
    }
    Write-Host "Publish succeeded for $rid"
    $out = Join-Path -Path (Join-Path -Path 'Encryption check Tool' -ChildPath "bin\$Configuration\net8.0-windows\$rid\publish") -ChildPath 'Encryption check Tool.exe'
    Write-Host "Published EXE: $out"
}
