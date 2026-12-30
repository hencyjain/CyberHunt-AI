$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "setup.bat") @args
exit $LASTEXITCODE
