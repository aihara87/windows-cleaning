$ErrorActionPreference = 'Stop'

$repoRoot = $PSScriptRoot
$cacheRoot = Join-Path $repoRoot '.cache'

$cacheDirs = @(
    'nuget\packages',
    'nuget\http',
    'nuget\plugins',
    'dotnet',
    'pip',
    'uv',
    'pycache',
    'tmp'
)

foreach ($dir in $cacheDirs) {
    $fullPath = Join-Path $cacheRoot $dir
    if (-not (Test-Path -LiteralPath $fullPath)) {
        New-Item -ItemType Directory -Path $fullPath -Force | Out-Null
    }
}

$env:DOTNET_CLI_HOME = Join-Path $cacheRoot 'dotnet'
$env:NUGET_PACKAGES = Join-Path $cacheRoot 'nuget\packages'
$env:NUGET_HTTP_CACHE_PATH = Join-Path $cacheRoot 'nuget\http'
$env:NUGET_PLUGINS_CACHE_PATH = Join-Path $cacheRoot 'nuget\plugins'
$env:PIP_CACHE_DIR = Join-Path $cacheRoot 'pip'
$env:UV_CACHE_DIR = Join-Path $cacheRoot 'uv'
$env:PYTHONPYCACHEPREFIX = Join-Path $cacheRoot 'pycache'
$env:TEMP = Join-Path $cacheRoot 'tmp'
$env:TMP = Join-Path $cacheRoot 'tmp'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
