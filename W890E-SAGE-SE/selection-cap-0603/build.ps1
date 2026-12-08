param([string]$InputsRoot, [string]$Out, [string]$Scratch, [string]$Zig, [string]$PythonPackages, [string]$Encoder)
$ErrorActionPreference = 'Stop'
if (!$InputsRoot) { $InputsRoot = git -C $PSScriptRoot rev-parse --show-toplevel }
$InputsRoot = (Resolve-Path -LiteralPath $InputsRoot).Path
if (!$Out) { $Out = Join-Path $PSScriptRoot 'offline-review' }
if (!$Scratch) { $Scratch = Join-Path $InputsRoot '.tmp-codex/w890e-0603-selection-build' }
if (!$Zig) { $Zig = Join-Path $InputsRoot '.tmp-codex/W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe' }
if (!$PythonPackages) { $PythonPackages = Join-Path (Split-Path $InputsRoot -Parent) 'octool/build/firmware-tools/python' }
if (!$Encoder) {
    $gitDir = Split-Path (Get-Command git -CommandType Application | Select-Object -First 1).Source -Parent
    $Encoder = Join-Path (Split-Path $gitDir -Parent) 'mingw64/bin/liblzma-5.dll'
}
$python = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { $python = 'python' }
$stock = Join-Path $InputsRoot 'local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP'
$archive = Join-Path $InputsRoot 'local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip'
$cache = [IO.Path]::GetFullPath((Join-Path $InputsRoot '.tmp-codex')) + [IO.Path]::DirectorySeparatorChar
$scratchPath = [IO.Path]::GetFullPath($Scratch)
if (!$scratchPath.StartsWith($cache,[StringComparison]::OrdinalIgnoreCase)) { throw 'Use the project .tmp-codex for temporary files' }
$tempPath = Join-Path $scratchPath 'tmp'
[void][IO.Directory]::CreateDirectory($tempPath)
$saved = @{}
$vars = @{TEMP=$tempPath; TMP=$tempPath; TMPDIR=$tempPath; PYTHONDONTWRITEBYTECODE='1'; PYTHONIOENCODING='utf-8';
          PIP_CACHE_DIR=(Join-Path $scratchPath 'pip-cache'); UV_CACHE_DIR=(Join-Path $scratchPath 'uv-cache')}
try {
    foreach ($name in $vars.Keys) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name,$vars[$name])
    }
    & $python -B (Join-Path $PSScriptRoot 'build.py') --archive $archive --stock $stock --zig $Zig --encoder $Encoder --packages $PythonPackages --scratch $scratchPath --out $Out
    $rc = $LASTEXITCODE
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name,$saved[$name]) }
}
exit $rc
