param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$NewVersion,
    [switch]$SkipPyPI
)

$ErrorActionPreference = "Stop"
Set-Location "C:\Users\cqhor\hopper-lang"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Write-Host "=== [1/7] PRE-FLIGHT: 7-BIT ASCII & UNIT TESTS ===" -ForegroundColor Cyan
$nonAscii = git ls-files | Where-Object {
    (Test-Path $_) -and ([System.IO.File]::ReadAllBytes((Resolve-Path $_)) | Where-Object { $_ -gt 127 })
}
if ($nonAscii) { throw "Non-ASCII bytes detected in: $($nonAscii -join ', ')" }

python -m unittest discover -p "test_*.py"
if ($LASTEXITCODE -ne 0) { throw "Unit test suite failed. Release aborted." }

Write-Host "=== [2/7] VERSION BUMP -> $NewVersion ===" -ForegroundColor Cyan
$curVer = (Select-String -Path ".\pyproject.toml" -Pattern 'version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$escapedCur = [Regex]::Escape($curVer)
foreach ($f in @("pyproject.toml", "cqurc.py", "verify.py", "README.md")) {
    if (Test-Path $f) {
        $txt = [System.IO.File]::ReadAllText("$PWD\$f")
        $txt = $txt -replace $escapedCur, $NewVersion
        [System.IO.File]::WriteAllText("$PWD\$f", ($txt -replace "`r`n", "`n"), $utf8NoBom)
    }
}

Write-Host "=== [3/7] SYNC SHA256SUMS.TXT ===" -ForegroundColor Cyan
$existing = Get-Content "$PWD\SHA256SUMS.txt" | Where-Object { $_ -match "^[0-9a-fA-F]{64}\s+\*?(.+)$" }
$sumLines = @()
foreach ($line in $existing) {
    if ($line -match "^[0-9a-fA-F]{64}\s+\*?(.+)$") {
        $rel = $Matches[1].Trim()
        $full = Join-Path $PWD $rel
        if (Test-Path $full) {
            $h = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLower()
            $sumLines += "$h  $rel"
        }
    }
}
[System.IO.File]::WriteAllText("$PWD\SHA256SUMS.txt", (($sumLines -join "`n") + "`n"), $utf8NoBom)

Write-Host "=== [4/7] BUILD & TWINE CHECK ===" -ForegroundColor Cyan
if (Test-Path ".\dist") { Remove-Item ".\dist\*" -Force }
python -m build
if ($LASTEXITCODE -ne 0) { throw "Wheel/tarball build failed." }
python -m twine check dist/cqur_lang-$NewVersion*
if ($LASTEXITCODE -ne 0) { throw "twine check failed." }

Write-Host "=== [5/7] GIT COMMIT & PUSH ===" -ForegroundColor Cyan
git add -A
git commit -m "Release cqur-lang v$NewVersion"
git push
if ($LASTEXITCODE -ne 0) { throw "git push failed." }

if (-not $SkipPyPI) {
    Write-Host "=== [6/7] PYPI UPLOAD ===" -ForegroundColor Cyan
    python -m twine upload dist/cqur_lang-$NewVersion*
    if ($LASTEXITCODE -ne 0) { throw "PyPI upload failed." }

    Write-Host "=== [7/7] POLL PYPI SIMPLE CDN & ISOLATED VENV SMOKE TEST ===" -ForegroundColor Cyan
    $tmp = Join-Path $env:TEMP "cqur_smoke_$NewVersion"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    python -m venv $tmp
    $installed = $false
    for ($i = 1; $i -le 12; $i++) {
        & "$tmp\Scripts\pip.exe" install --quiet --no-cache-dir "cqur-lang==$NewVersion" 2>$null
        if ($LASTEXITCODE -eq 0) { $installed = $true; break }
        Write-Host "Waiting for PyPI Simple CDN propagation ($i/12)..."
        Start-Sleep -Seconds 5
    }
    if (-not $installed) { Remove-Item $tmp -Recurse -Force; throw "Timed out waiting for PyPI Simple CDN." }
    $smoke = (& "$tmp\Scripts\cqurc.exe" verify 2>&1 | Out-String) + "`r`n" + (& "$tmp\Scripts\cqurc.exe" --redteam 2>&1 | Out-String)
    Remove-Item $tmp -Recurse -Force }
    python -m venv $tmp
    & "$tmp\Scripts\pip.exe" install --quiet --no-cache-dir "cqur-lang==$NewVersion"
    $smoke = & "$tmp\Scripts\cqurc.exe" verify 2>&1 | Out-String
    Remove-Item $tmp -Recurse -Force
    Write-Host $smoke
    $smoke | Set-Clipboard
}

Write-Host "DONE: cqur-lang v$NewVersion released and verified." -ForegroundColor Green
