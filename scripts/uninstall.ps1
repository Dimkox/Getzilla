# The probe exits before the external interpreter can retire the checkout.
$ErrorActionPreference = 'Stop'
try {
    $root = Split-Path -Parent $PSScriptRoot
    $core = Join-Path $PSScriptRoot 'getzilla_self_uninstall.py'
    $forward = @($args)
    if ($forward.Count -gt 0 -and $forward[0] -ieq 'self-uninstall') {
        $forward = @($forward | Select-Object -Skip 1)
    }
    $probe = Join-Path $root '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) {
        if ($forward -notcontains '--dry-run') { throw 'Installed virtual environment is unavailable.' }
        $probe = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    }
    $encoded = & $probe -I -S -B -c 'import base64,sys; print(base64.b64encode(sys._base_executable.encode()).decode())'
    if ($LASTEXITCODE -ne 0 -or $encoded -isnot [string]) { throw 'Python probe failed.' }
    $base = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
    if (-not $base -or -not [IO.Path]::IsPathRooted($base)) {
        throw 'Cannot identify an external Python interpreter.'
    }
    $worker = Get-Item -LiteralPath $base
    if ($worker.PSIsContainer -or ($worker.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $worker.FullName.StartsWith(($root + '\'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Cannot verify an external Python interpreter.'
    }
    Set-Location -LiteralPath ([Environment]::SystemDirectory)
    & $worker.FullName -I -S -B $core @forward
    exit $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine('Could not verify or start the external Python. Check the installed virtual environment or use --dry-run.')
    exit 2
}
