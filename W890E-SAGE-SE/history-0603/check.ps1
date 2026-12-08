param(
    [string]$InputsRoot,
    [string]$Python,
    [string]$Qemu,
    [string]$Zig,
    [string]$PythonPackages,
    [string]$Lzma,
    [string]$Scratch
)
$ErrorActionPreference = 'Stop'
if (!$InputsRoot) { $InputsRoot = (git -C $PSScriptRoot rev-parse --show-toplevel) }
$InputsRoot = (Resolve-Path -LiteralPath $InputsRoot).Path
$board = Join-Path $InputsRoot 'local/tracks/W890E-SAGE-SE'
$archive = Join-Path $InputsRoot 'local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip'
$stock = Join-Path $board 'recovery/0603/A5709.CAP'
$toolsDir = Join-Path $InputsRoot '.tmp-codex/W790E-SAGE-SE/tools'
if (!$Python) {
    $Python = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    if (!(Test-Path -LiteralPath $Python -PathType Leaf)) { $Python = 'python' }
}
if (!$Zig) { $Zig = Join-Path $toolsDir 'zig-x86_64-windows-0.14.1/zig.exe' }
if (!$Qemu) { $Qemu = Join-Path $toolsDir 'qemu/qemu-system-x86_64.exe' }
if (!$PythonPackages) { $PythonPackages = Join-Path (Split-Path $InputsRoot -Parent) 'octool/build/firmware-tools/python' }
if (!$Lzma) {
    $gitRoot = Split-Path (Split-Path (Get-Command git -CommandType Application | Select-Object -First 1).Source -Parent) -Parent
    $Lzma = Join-Path $gitRoot 'mingw64/bin/liblzma-5.dll'
}
if (!$Scratch) { $Scratch = Join-Path $InputsRoot '.tmp-codex/w890e-history-loader' }
$scratchPath = [IO.Path]::GetFullPath($Scratch)
$cacheRoot = [IO.Path]::GetFullPath((Join-Path $InputsRoot '.tmp-codex')) + [IO.Path]::DirectorySeparatorChar
if (!$scratchPath.StartsWith($cacheRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Choose scratch storage under the project .tmp-codex' }
$tempPath = Join-Path $scratchPath 'tmp'
[void][IO.Directory]::CreateDirectory($tempPath)
$saved = @{}
$settings = @{TEMP=$tempPath; TMP=$tempPath; TMPDIR=$tempPath; PYTHONDONTWRITEBYTECODE='1'; PYTHONIOENCODING='utf-8';
              PIP_CACHE_DIR=(Join-Path $scratchPath 'pip-cache'); UV_CACHE_DIR=(Join-Path $scratchPath 'uv-cache')}
try {
    foreach ($key in $settings.Keys) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key)
        [Environment]::SetEnvironmentVariable($key, $settings[$key])
    }
    & $Python -B (Join-Path $PSScriptRoot 'verify_history.py') $archive --stock $stock --qemu $Qemu --zig $Zig --emulator-dir $PythonPackages --historical-lzma $Lzma --scratch $scratchPath
    $rc = $LASTEXITCODE
} finally {
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
}
exit $rc
