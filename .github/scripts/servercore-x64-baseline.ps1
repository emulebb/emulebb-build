#Requires -Version 7.6
# Inspect a stock Windows container without executing the retained daemon.
$ErrorActionPreference = 'Stop'
$runId = '47302877981'
$sourceSha = '66932609fbe75b4f4cfb78c3f9e0d6ef8d60e06e'
$artifactId = '15826305390'
$archiveSha = 'a9f6feedf563afd94ee5c1515ed8afbf59e0c9e633e1375c0e84f09879fc4edc'
$zipSha = 'aaa5381d344a3025950633695f3b973935a865e85e3e8311b11d361128152c16'
$version = '0.1.0-beta.2.nightly.20261204.g66932609'
$image = 'mcr.microsoft.com/windows/servercore@sha256:e3945d74c66f90f05c156bf32ad22f6642f27166a090cbd45a2035aab054c83e'
$run = Join-Path $env:RUNNER_TEMP 'servercore-x64-baseline'
[void](New-Item -ItemType Directory $run)
$report = [ordered]@{status = 'failed'; publishable = $false; daemonLaunched = $false; phase = 'host'}
$container = $null
try {
    if ($env:GITHUB_REPOSITORY -cne 'emulebb/emulebb-build' -or $env:GITHUB_REF_TYPE -cne 'branch' -or
        $env:REQUESTED_VERSION -cne $version -or $env:CONFLICTING_MODE -ne 'false') {
        throw 'Select the exact retained version and no other diagnostic'
    }
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $dockerService = Get-Service -Name docker -ErrorAction SilentlyContinue
    if ($dockerService) {
        $report.dockerServiceInitialStatus = [string]$dockerService.Status
        if ($dockerService.Status -eq 'Stopped') {
            Start-Service -InputObject $dockerService
            $dockerService.WaitForStatus('Running', [TimeSpan]::FromSeconds(25))
        }
    } else {
        $report.dockerServiceInitialStatus = 'Unavailable'
    }
    $engine = docker info --format '{{json .}}' | ConvertFrom-Json
    if ($LASTEXITCODE -or $engine.OSType -ne 'windows' -or $engine.Architecture -notin @('x86_64', 'amd64') -or
        $os.CurrentBuildNumber -ne '26100') { throw 'Expected Windows x64 Docker and host build 26100' }
    $dockerFree = (Get-Item -LiteralPath $engine.DockerRootDir).PSDrive.Free
    $outputFree = (Get-Item -LiteralPath $run).PSDrive.Free
    $report.host = @{build = "10.0.$($os.CurrentBuildNumber).$($os.UBR)"; engine = $engine.ServerVersion;
                     dockerFree = $dockerFree; outputFree = $outputFree; runnerImage = $env:ImageVersion}
    if ([math]::Min($dockerFree, $outputFree) -lt 10GB) { throw 'Pinned Server Core image requires 10 GiB free' }

    $report.phase = 'zip-provenance'
    $api = 'repos/emulebb/emulebb-rust/actions'
    $producer = gh api "$api/runs/$runId/attempts/1" | ConvertFrom-Json
    if ($LASTEXITCODE -or "$($producer.id)" -ne $runId -or $producer.run_attempt -ne 1 -or
        $producer.workflow_id -ne 374105749 -or $producer.path -cne '.github/workflows/nightly.yml' -or
        $producer.head_branch -cne 'main' -or $producer.head_sha -cne $sourceSha -or $producer.conclusion -cne 'success' -or
        $producer.repository.full_name -cne 'emulebb/emulebb-rust' -or
        $producer.head_repository.full_name -cne 'emulebb/emulebb-rust') { throw 'Unverified original Nightly attempt' }
    $artifact = gh api "$api/artifacts/$artifactId" | ConvertFrom-Json
    if ($LASTEXITCODE -or "$($artifact.id)" -ne $artifactId -or "$($artifact.workflow_run.id)" -ne $runId -or
        $artifact.workflow_run.head_sha -cne $sourceSha -or $artifact.expired -ne $false -or
        $artifact.name -cne 'emulebb-rust-native-payload-windows-x64' -or
        $artifact.digest -cne "sha256:$archiveSha") { throw 'Unexpected Actions archive identity' }
    $archive = Join-Path $run 'actions.zip'
    if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw 'Binary native redirection requires PowerShell 7.4+' }
    gh api "$api/artifacts/$artifactId/zip" > $archive
    if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $archive).Hash -ne $archiveSha) { throw 'Actions archive hash mismatch' }
    $inputDir = New-Item -ItemType Directory (Join-Path $run 'input')
    $asset = "emulebb-rust-v$version-windows-x64.zip"
    $package = Join-Path $inputDir.FullName 'retained.zip'
    $outer = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $members = @($outer.Entries | Where-Object { $_.FullName -ceq $asset })
        $manifests = @($outer.Entries | Where-Object { $_.FullName -ceq "$asset.manifest.json" })
        if ($members.Count -ne 1 -or $manifests.Count -ne 1 -or $manifests[0].Length -gt 65536) {
            throw 'Unexpected retained ZIP inventory'
        }
        $reader = [IO.StreamReader]::new($manifests[0].Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        if ($manifest.asset -cne $asset -or $manifest.platform -cne 'x64' -or $manifest.sha256 -cne $zipSha -or
            $manifest.workflow.runId -ne $runId -or $manifest.workflow.runAttempt -ne '1' -or
            $manifest.workflow.workflowSha -cne $sourceSha -or $manifest.source.emulebbRust.commit -cne $sourceSha) {
            throw 'Retained ZIP manifest identity mismatch'
        }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($members[0], $package)
    } finally { $outer.Dispose() }
    if ((Get-FileHash -LiteralPath $package).Hash -ne $zipSha) { throw 'Retained ZIP hash mismatch' }
    $report.zip = @{sha256 = $zipSha; source = $sourceSha; producerRun = $runId; artifactId = $artifactId; archiveSha256 = $archiveSha}

    $report.phase = 'image'
    docker pull $image
    if ($LASTEXITCODE) { throw 'Pinned Microsoft image pull failed' }
    $actual = (docker image inspect $image | ConvertFrom-Json)[0]
    if ($LASTEXITCODE -or $actual.Os -ne 'windows' -or $actual.Architecture -ne 'amd64' -or
        $actual.OsVersion -ne '10.0.26100.33828' -or $image -notin $actual.RepoDigests) { throw 'Microsoft image identity mismatch' }
    $report.image = @{reference = $image; osVersion = $actual.OsVersion; architecture = $actual.Architecture}

    $report.phase = 'container'
    $fixture = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'servercore-x64-guest.ps1.in') -Raw
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($fixture))
    $mount = "type=bind,source=$($inputDir.FullName),target=C:\input,readonly"
    $command = @('create', '--isolation', 'process', '--network', 'none', '--mount', $mount,
                 '--env', "EXPECTED_ZIP_SHA=$zipSha", $image,
                 'powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)
    $container = docker @command
    if ($LASTEXITCODE -or $container -cnotmatch '^[a-f0-9]{64}$') { throw 'Could not create isolated container' }
    $config = (docker inspect $container | ConvertFrom-Json)[0]
    if ($LASTEXITCODE -or $config.HostConfig.Isolation -cne 'process' -or $config.HostConfig.NetworkMode -cne 'none' -or
        $config.Mounts.Count -ne 1 -or $config.Mounts[0].RW -ne $false) { throw 'Container isolation or readonly mount differs' }
    $report.isolation = @{mode = 'process'; network = 'none'; readonlyPackageMount = $true}
    $result = docker start -a $container
    $startExit = $LASTEXITCODE
    $status = (docker inspect $container | ConvertFrom-Json)[0].State
    if ($LASTEXITCODE) { throw 'Could not read container exit status' }
    $jsonLine = @($result | Where-Object { $_ -match '^\{.*\}$' })
    if ($jsonLine.Count -eq 1) { $report.guest = $jsonLine[0] | ConvertFrom-Json }
    if ($startExit -or $status.ExitCode -or $report.guest.status -ne 'passed') { throw 'Container baseline failed' }
    $report.status = 'passed'
} finally {
    if ($container -cmatch '^[a-f0-9]{64}$') { docker rm $container | Out-Null }
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $run 'baseline.json')
}
