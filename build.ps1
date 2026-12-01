# Builds dist\LagDoctor.exe with the C# compiler that ships with Windows (.NET Framework 4).
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'csc.exe (.NET Framework 4) not found.' }

New-Item -ItemType Directory -Force -Path dist | Out-Null
& $csc /nologo /target:exe /platform:anycpu /optimize+ `
    /out:dist\LagDoctor.exe `
    /resource:LagDoctor.ps1,LagDoctor.ps1 `
    launcher\LagDoctor.cs
if ($LASTEXITCODE -ne 0) { throw "csc failed with exit code $LASTEXITCODE" }
Get-Item dist\LagDoctor.exe | Select-Object Name, Length, LastWriteTime
