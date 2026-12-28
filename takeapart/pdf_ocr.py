"""Windows inbox PDF renderer and OCR. Input stays in memory and off the command line."""
import base64
import json
import os
import re
from pathlib import Path
import subprocess


_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Data.Pdf.PdfDocument,Windows.Data.Pdf,ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream,Windows.Storage.Streams,ContentType=WindowsRuntime]
$methods = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1
}
$operation = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation' + [char]96 + '1' } | Select-Object -First 1
$action = $methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' } | Select-Object -First 1
function Wait-WinResult($op, $type) {
    if ($type) { $task = $operation.MakeGenericMethod($type).Invoke($null, @($op)) }
    else { $task = $action.Invoke($null, @($op)) }
    $task.GetAwaiter().GetResult()
}
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (!$engine) {
    $language = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | Select-Object -First 1
    if (!$language) { throw "OCR language unavailable" }
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($language)
}
$memory = [IO.MemoryStream]::new()
[Console]::OpenStandardInput().CopyTo($memory)
$memory.Position = 0
$stream = [IO.WindowsRuntimeStreamExtensions]::AsRandomAccessStream($memory)
try {
    $doc = Wait-WinResult ([Windows.Data.Pdf.PdfDocument]::LoadFromStreamAsync($stream)) ([Windows.Data.Pdf.PdfDocument])
    $remaining = 8000000
    foreach ($n in $env:TA_OCR_PAGES.Split(',')) {
        $page = $bitmap = $buffer = $null
        try {
            $page = $doc.GetPage([uint32]$n - 1)
            $buffer = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
            $options = [Windows.Data.Pdf.PdfPageRenderOptions]::new()
            $scale = [Math]::Min(2400,[Windows.Media.Ocr.OcrEngine]::MaxImageDimension) / [Math]::Max($page.Size.Width,$page.Size.Height)
            if ($page.Size.Width -le 0 -or $page.Size.Height -le 0) { throw 'Bad page size' }
            $options.DestinationWidth = [uint32]($page.Size.Width * $scale)
            $options.DestinationHeight = [uint32]($page.Size.Height * $scale)
            $null = Wait-WinResult ($page.RenderToStreamAsync($buffer,$options))
            $buffer.Seek(0)
            $decoder = Wait-WinResult ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($buffer)) ([Windows.Graphics.Imaging.BitmapDecoder])
            $bitmap = Wait-WinResult ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
            $result = Wait-WinResult ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
            $words = @(foreach ($line in $result.Lines) {
                foreach ($word in $line.Words) {
                    $r = $word.BoundingRect
                    ,@($word.Text,$r.X,$r.Y,$r.Width,$r.Height)
                }
            })
            if ($words.Count -gt 12000) { throw 'Too many OCR words' }
            $lineJson = ConvertTo-Json -Compress -Depth 4 -InputObject @{page=$n;words=$words}
            $remaining -= $lineJson.Length
            if ($remaining -lt 0) { break }
            [Console]::WriteLine($lineJson)
        } catch { [Console]::Error.WriteLine($_.Exception.Message) }
        finally {
            if ($bitmap) { $bitmap.Dispose() }
            if ($buffer) { $buffer.Dispose() }
            if ($page) { $page.Dispose() }
        }
    }
} finally { $stream.Dispose(); $memory.Dispose() }
"""


def _layout(words):
    """Reassemble columns by baseline, as OCR often returns each column separately."""
    rows = []
    for text, x, y, w, h in sorted(words, key=lambda a: a[2] + a[4]/2):
        mid = y + h/2
        if not rows or mid - rows[-1][0] > max(4, h*.6):
            rows.append((mid, []))
        rows[-1][1].append((x, w, h, text))
    lines = []
    for _, cells in rows:
        line, end = "", 0
        for x, width, height, text in sorted(cells):
            gap = x - end
            spaces = 0 if gap < height*.14 else max(1, min(150, round(gap/15)))
            line += " " * spaces + text
            end = x + width
        # Preserve a split signal as a single cell without inventing missing punctuation.
        fields = re.split(r" {5,}", line.strip())
        if len(fields) >= 2 and re.fullmatch(r"[A-Z]{0,3}\d+", fields[0]):
            fields[1] = re.sub(r" +", "·", fields[1])
            line = "     ".join(fields)
        lines.append(line)
    return "\n".join(lines)


def recognize(raw, pages):
    if os.name != "nt":
        raise RuntimeError("扫描件识别需要 Windows OCR")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    cmd = [str(exe), "-NoProfile", "-NonInteractive", "-EncodedCommand",
           base64.b64encode(_SCRIPT.encode("utf-16le")).decode("ascii")]
    env = dict(os.environ, TA_OCR_PAGES=",".join(map(str, pages)))
    try:
        proc = subprocess.run(cmd, input=raw, capture_output=True, env=env,
                              creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
    except subprocess.TimeoutExpired:
        raise TimeoutError("Windows OCR 超时（90 秒）") from None
    if proc.returncode or not proc.stdout:
        raise RuntimeError("Windows OCR 无法识别该文档：" + proc.stderr.decode("utf8", "replace")[:220])
    result = {}
    for line in proc.stdout.decode("utf-8-sig").splitlines():
        record = json.loads(line)
        result[int(record["page"])] = _layout(record["words"])
    return result
