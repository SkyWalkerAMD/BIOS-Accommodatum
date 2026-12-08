# Windows PowerShell 5.1 and the local en-US Windows OCR language pack.
param([Parameter(Mandatory = $true)][string]$Archive)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
Add-Type -AssemblyName System.IO.Compression.FileSystem
[void][Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
[void][Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
[void][Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
[void][Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType=WindowsRuntime]
[void][Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime]

$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
} | Select-Object -First 1

function Wait-Operation($operation, [Type]$resultType) {
    $task = $asTask.MakeGenericMethod($resultType).Invoke($null, @($operation))
    $task.GetAwaiter().GetResult()
}

function Read-Entry($entry) {
    $inputStream = $entry.Open()
    $copy = [IO.MemoryStream]::new()
    try {
        $inputStream.CopyTo($copy)
        return ,$copy.ToArray()
    } finally {
        $inputStream.Dispose()
        $copy.Dispose()
    }
}

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new('en-US'))
if ($null -eq $engine) { throw 'The local en-US Windows OCR language pack is required' }
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive))
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $manifests = @($zip.Entries | Where-Object { $_.FullName.EndsWith('/hardware_delta07/component_manifest.json') })
    if ($manifests.Count -ne 1) { throw 'Expected exactly one historical capture manifest' }
    $manifest = [Text.Encoding]::UTF8.GetString((Read-Entry $manifests[0])) | ConvertFrom-Json
    $images = @($manifest.external_bindings | Where-Object { $_.path.EndsWith('.png') })
    if (-not $images.Count) { throw 'The manifest lists no PNG bindings' }
    $hits = [ordered]@{ bound_png_entries = 0; setup_info_and_0603 = 0; same_screen_model_and_main_and_0603 = 0 }
    foreach ($item in $images) {
        $found = $false
        foreach ($candidate in $zip.Entries | Where-Object { $_.Length -eq $item.bytes }) {
            [byte[]]$raw = Read-Entry $candidate
            $digest = ([BitConverter]::ToString($hasher.ComputeHash($raw))).Replace('-', '').ToLowerInvariant()
            if ($digest -ne $item.sha256) { continue }
            $found = $true
            $hits.bound_png_entries++
            $memory = [IO.MemoryStream]::new($raw)
            $stream = [System.IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($memory)
            $bitmap = $null
            try {
                $decoder = Wait-Operation ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
                $bitmap = Wait-Operation ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
                $result = Wait-Operation ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
                $visible = $result.Text
                if ($visible -match '\bSetup\b' -and $visible -match 'BIOS\s+Information' -and $visible -match '\b0603\b') {
                    $hits.setup_info_and_0603++
                    if ($visible -match '\bMain\b' -and $visible -match '\bW890E[\s-]*SAGE[\s-]*SE\b') {
                        $hits.same_screen_model_and_main_and_0603++
                    }
                }
            } finally {
                if ($null -ne $bitmap) { $bitmap.Dispose() }
                $stream.Dispose()
                $memory.Dispose()
            }
            break
        }
        if (-not $found) { throw 'A referenced PNG is missing or has a different digest' }
    }
    # Never print OCR text, image bytes, names, hashes, or site bindings.
    $hits | ConvertTo-Json
} finally {
    $hasher.Dispose()
    $zip.Dispose()
}
