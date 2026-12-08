$runtime = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
if (-not (Test-Path -LiteralPath $runtime -PathType Leaf)) {
    $runtime = 'python'
}
& $runtime -B (Join-Path $PSScriptRoot 'check.py') @args
exit $LASTEXITCODE
