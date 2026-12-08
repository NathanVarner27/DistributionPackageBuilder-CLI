# Compatibility entry point. Build from Build-WindowsEXE.ps1 in new scripts.
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Build-WindowsEXE.ps1') @args
