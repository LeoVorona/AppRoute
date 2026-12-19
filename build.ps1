$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force dist\Chrome | Out-Null
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /target:winexe /codepage:65001 /platform:x64 /win32manifest:admin.manifest /reference:Microsoft.CSharp.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll /out:dist\AppRoute.exe AppRoute.cs
    if ($LASTEXITCODE) { throw 'AppRoute compilation failed' }
    Copy-Item manifest.json,popup.html,popup.js,routing.js,worker.js dist\Chrome -Force
    Copy-Item LICENSE-*.txt dist -Force
} finally {
    Pop-Location
}
