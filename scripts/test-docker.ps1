# Build and test ARTEX in throwaway Docker containers (docker-compose.test.yml).
# No Go, Node or PostgreSQL needed on this PC, only Docker Desktop. The same
# commands exist in scripts/test-docker.sh.
#
#   powershell -ExecutionPolicy Bypass -File scripts\test-docker.ps1 <command>
#
#   build                  gofmt, go mod checks, go build, go vet, traffic/hookvm
#   test <pkg> [go flags]  go test -race of one package: test ./server -run TestX
#   root                   the permission tests that need root
#   all                    build + the three CI test groups + root + SQL scripts
#                          (not in it: ui, and the CI jobs for shell scripts, Helm,
#                          Python, JEPA and govulncheck; Helm chart tests skip)
#   ui                     biome, tsc, UI tests, UI build, go build -tags embedui
#   clean-cache            remove the cache volumes and images of this script
#
# Environment variables:
#   ARTEX_TEST_CPUS        CPUs per test container (default 2)
#   ARTEX_TEST_MEMORY      memory per test container (default 4g)
#   ARTEX_TEST_SEQUENTIAL  1 = run the three groups of "all" one after another,
#                          0 = together, up to 3 times the limits above (default:
#                          together only if Docker has at least 15 GiB of memory)
#   ARTEX_TEST_VERBOSE     1 = full go test -v output
#
# The first run downloads images and dependencies and takes much longer.
# The exit code is 0 only when every step passed.

# docker writes progress to stderr: with "Stop", Windows PowerShell 5.1 can turn
# that into a terminating error. Exit codes are checked one by one instead.
$ErrorActionPreference = 'Continue'

$repo = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $repo 'docker-compose.test.yml'
$cacheVolumes = @('artex-citest-gomod', 'artex-citest-gocache', 'artex-citest-npm')
$images = @('artex-citest-go:local', 'artex-citest-node:local')
$inner = '/work/src/scripts/test-docker-inner.sh'

function Show-Usage {
    Write-Host 'usage: test-docker.ps1 build | test <pkg> [go flags] | root | all | ui | clean-cache'
}

$command = ''
$rest = @()
if ($args.Count -gt 0) { $command = [string]$args[0] }
if ($args.Count -gt 1) { $rest = @($args[1..($args.Count - 1)] | ForEach-Object { [string]$_ }) }

if (@('build', 'test', 'root', 'all', 'ui', 'clean-cache') -notcontains $command) {
    Show-Usage
    exit 2
}
if ($command -eq 'test' -and $rest.Count -eq 0) {
    Show-Usage
    exit 2
}

$ncpu = & docker info --format '{{.NCPU}}'
if ($LASTEXITCODE -ne 0) {
    Write-Host 'error: Docker is not available. Start Docker Desktop and retry.'
    exit 1
}

if ($command -eq 'clean-cache') {
    $code = 0
    foreach ($v in $cacheVolumes) {
        if (& docker volume ls -q --filter "name=^$v`$") {
            & docker volume rm $v
            if ($LASTEXITCODE -ne 0) { $code = 1 }
        }
    }
    foreach ($i in $images) {
        if (& docker image ls -q $i) {
            & docker image rm $i
            if ($LASTEXITCODE -ne 0) { $code = 1 }
        }
    }
    exit $code
}

# Docker refuses a CPU limit above what it has.
if (-not $env:ARTEX_TEST_CPUS -and [int]$ncpu -lt 2) { $env:ARTEX_TEST_CPUS = '1' }
# Three groups and their databases together may need 15 GiB with the default limits.
if (-not $env:ARTEX_TEST_SEQUENTIAL) {
    $mem = & docker info --format '{{.MemTotal}}'
    if ([long]$mem -lt 15GB) { $env:ARTEX_TEST_SEQUENTIAL = '1' }
}

# A project of its own per run, and an empty env file so that compose does not
# read the .env of an installation in the repository root.
$project = "artex-citest-$PID"
$envFile = [System.IO.Path]::GetTempFileName()
$compose = @('compose', '--project-name', $project, '--env-file', $envFile, '--file', $composeFile)
$failed = New-Object System.Collections.Generic.List[string]

# Runs one container to completion and records a failure under $Name.
function Invoke-Step {
    param([string]$Name, [string[]]$RunArgs)
    Write-Host "`n==== $Name"
    & docker @compose run --rm -T @RunArgs | Out-Host
    if ($LASTEXITCODE -ne 0) {
        $failed.Add($Name)
        return $false
    }
    return $true
}

function Initialize-Run {
    param([string[]]$ImageServices)
    foreach ($v in $cacheVolumes) {
        & docker volume create --label io.artex.citest=1 $v | Out-Null
        if ($LASTEXITCODE -ne 0) { $failed.Add('cache volumes'); return $false }
    }
    & docker @compose build @ImageServices | Out-Host
    if ($LASTEXITCODE -ne 0) { $failed.Add('image build'); return $false }
    return (Invoke-Step 'copy source' @('sync'))
}

function Invoke-GoDeps {
    param([string]$Mode)
    return (Invoke-Step 'go dependencies (network)' @('go-deps', 'bash', $inner, 'go-deps', $Mode))
}

# The three CI groups at the same time. Each has its own database.
function Invoke-Shards {
    $shards = @('shard-server', 'shard-trafficdb', 'shard-other')
    if ($env:ARTEX_TEST_SEQUENTIAL -eq '1') {
        foreach ($s in $shards) { [void](Invoke-Step $s @($s)) }
        return
    }
    Write-Host "`n==== test groups: $($shards -join ', ')"
    & docker @compose up --detach @shards | Out-Host
    if ($LASTEXITCODE -ne 0) { $failed.Add('test groups did not start'); return }
    & docker @compose logs --follow @shards | Out-Host
    foreach ($s in $shards) {
        $id = & docker @compose ps --all --quiet $s
        $code = ''
        if ($id) { $code = & docker wait $id }
        Write-Host "$s exit code: $code"
        if ("$code" -ne '0') { $failed.Add($s) }
    }
}

try {
    switch ($command) {
        'build' {
            if ((Initialize-Run @('go-image')) -and (Invoke-GoDeps 'full')) {
                [void](Invoke-Step 'go checks' @('checks', 'bash', $inner, 'checks'))
            }
        }
        'test' {
            if ((Initialize-Run @('go-image')) -and (Invoke-GoDeps '')) {
                [void](Invoke-Step "go test $($rest -join ' ')" (@('pkg', 'bash', $inner, 'pkg') + $rest))
            }
        }
        'root' {
            if ((Initialize-Run @('go-image')) -and (Invoke-GoDeps '')) {
                [void](Invoke-Step 'root tests' @('root', 'bash', $inner, 'root'))
            }
        }
        'all' {
            if ((Initialize-Run @('go-image')) -and (Invoke-GoDeps 'full')) {
                [void](Invoke-Step 'go checks' @('checks', 'bash', $inner, 'checks'))
                Invoke-Shards
                [void](Invoke-Step 'root tests' @('root', 'bash', $inner, 'root'))
                [void](Invoke-Step 'SQL scripts' @('sql'))
            }
        }
        'ui' {
            if ((Initialize-Run @('go-image', 'node-image')) -and (Invoke-GoDeps '') -and
                (Invoke-Step 'npm ci (network)' @('web-deps', 'bash', $inner, 'web-deps')) -and
                (Invoke-Step 'UI checks and build' @('web', 'bash', $inner, 'web'))) {
                [void](Invoke-Step 'go build -tags embedui' @('embed', 'bash', $inner, 'embed'))
            }
        }
    }
    $completed = $true
}
finally {
    # Only this run's project: its containers, networks, databases and work copy.
    & docker @compose down --volumes --remove-orphans | Out-Host
    Remove-Item -LiteralPath $envFile -ErrorAction SilentlyContinue
}

if (-not $completed) { exit 1 }
if ($failed.Count -gt 0) {
    Write-Host "`nFAILED: $($failed -join ', ')"
    exit 1
}
Write-Host "`nOK: $command"
exit 0
