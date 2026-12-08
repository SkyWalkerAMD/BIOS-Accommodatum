# Use the installed x64 Python runtime when running from this Codex workspace.
$runtime = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
if (-not (Test-Path -LiteralPath $runtime -PathType Leaf)) {
    $runtime = 'python'
}
& $runtime -B (Join-Path $PSScriptRoot 'reproduce.py') @args
exit $LASTEXITCODE
