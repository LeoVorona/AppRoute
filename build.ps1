param([string]$Dependencies = 'dist', [switch]$Package)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $output = if ($Package) { 'release\AppRoute-2.0-win-x64' } else { 'dist' }
    $chrome = Join-Path $output 'Chrome'
    New-Item -ItemType Directory -Force $chrome | Out-Null
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $resources = @()
    foreach ($file in 'sing-box.exe','wintun.dll') {
        $path = (Resolve-Path -LiteralPath (Join-Path $Dependencies $file)).Path
        $resources += "/resource:$path,$file"
    }
    foreach ($file in 'manifest.json','popup.html','popup.js','routing.js','worker.js','LICENSE-sing-box.txt','LICENSE-wintun.txt') {
        $resources += "/resource:$file,$file"
    }
    & $compiler /nologo /target:winexe /codepage:65001 /platform:x64 /win32manifest:admin.manifest /reference:Microsoft.CSharp.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll @resources "/out:$output\AppRoute.exe" AppRoute.cs
    if ($LASTEXITCODE) { throw 'AppRoute compilation failed' }
    $extension = 'manifest.json','popup.html','popup.js','routing.js','worker.js'
    Copy-Item $extension $chrome -Force
    Copy-Item LICENSE-*.txt $output -Force
    if ($Package) {
        Copy-Item 'Инструкция.txt' $output -Force
        $files = 'AppRoute.exe','Инструкция.txt','LICENSE-sing-box.txt','LICENSE-sing-box-GPL.txt','LICENSE-wintun.txt'
        $files += @($extension | ForEach-Object { "Chrome\$_" })
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::Open("$PSScriptRoot\$output.zip", 'Create')
        try {
            foreach ($file in $files) {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$PSScriptRoot\$output\$file", $file.Replace('\','/')) | Out-Null
            }
        } finally { $zip.Dispose() }
        Get-FileHash "$output.zip"
    }
} finally {
    Pop-Location
}
