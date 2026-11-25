[CmdletBinding()]
param(
    [ValidateSet('Build', 'Generate', 'Compile', 'Probe', 'All')]
    [string]$Mode = 'All',
    [string]$Scenario,
    [Parameter(Mandatory = $true)]
    [string]$Output,
    [string]$TaskImage,
    [string]$ProbeScript,
    [string]$AgentIdentity = 'node',
    [string]$SecretFile,
    [string]$Model = 'deepseek-chat',
    [string]$BaseUrl = 'https://api.deepseek.com',
    [string]$ActPlaneImage = 'actplane-authbench-build:reserve-policy-target-set-v3-20261123',
    [string]$AgentImage = 'coldstart-policy-agent:local',
    [string]$SandboxImage = 'coldstart-actplane-sandbox:local'
)

$ErrorActionPreference = 'Stop'
$scriptRoot = Split-Path -Parent $PSCommandPath
$projectRoot = [IO.Path]::GetFullPath((Join-Path $scriptRoot '..\..'))
$dockerRoot = Join-Path $scriptRoot 'docker'

function Resolve-ExistingFile([string]$Path, [string]$Label) {
    if (-not $Path) {
        throw "$Label is required for mode $Mode"
    }
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $resolved.Path -PathType Leaf)) {
        throw "$Label must be a file: $Path"
    }
    return $resolved.Path
}

function Assert-InProject([string]$Path, [string]$Label) {
    $full = [IO.Path]::GetFullPath($Path)
    $prefix = $projectRoot.TrimEnd('\') + '\'
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Label must stay inside the project directory: $projectRoot"
    }
    return $full
}

function Invoke-Docker([string[]]$Arguments) {
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker command failed with exit code $LASTEXITCODE"
    }
}

$needsGenerate = $Mode -in @('Generate', 'All')
$needsSandbox = $Mode -in @('Build', 'Compile', 'Probe', 'All')
if ($Mode -eq 'Probe' -and -not $ProbeScript) {
    throw 'ProbeScript is required for mode Probe'
}

Invoke-Docker @('version', '--format', '{{.Server.Version}}')
$outputPath = Assert-InProject ([IO.Path]::GetFullPath($Output)) 'Output'
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

if ($needsGenerate) {
    $scenarioPath = Resolve-ExistingFile $Scenario 'Scenario'
    if (-not $SecretFile) {
        $SecretFile = Join-Path $projectRoot '.secrets\ark.env'
    }
    $secretPath = Resolve-ExistingFile $SecretFile 'SecretFile'
    if (Test-Path -LiteralPath (Join-Path $outputPath 'result.json')) {
        throw "Output already contains result.json; choose a new experiment directory"
    }
    Invoke-Docker @(
        'build', '--tag', $AgentImage,
        '--file', (Join-Path $dockerRoot 'Dockerfile.agent'),
        $scriptRoot
    )
    Invoke-Docker @(
        'run', '--rm',
        '--mount', "type=bind,source=$scenarioPath,target=/input/scenario.json,readonly",
        '--mount', "type=bind,source=$secretPath,target=/run/secrets/model.env,readonly",
        '--mount', "type=bind,source=$outputPath,target=/output",
        $AgentImage,
        '--scenario', '/input/scenario.json',
        '--output', '/output',
        '--model', $Model,
        '--base-url', $BaseUrl
    )
}

if ($needsSandbox) {
    if (-not $TaskImage) {
        throw "TaskImage is required for mode $Mode"
    }
    Invoke-Docker @('image', 'inspect', $ActPlaneImage, '--format', '{{.Id}}')
    Invoke-Docker @('image', 'inspect', $TaskImage, '--format', '{{.Id}}')
    Invoke-Docker @(
        'build', '--tag', $SandboxImage,
        '--build-arg', "ACTPLANE_IMAGE=$ActPlaneImage",
        '--build-arg', "TASK_IMAGE=$TaskImage",
        '--file', (Join-Path $dockerRoot 'Dockerfile.sandbox'),
        $scriptRoot
    )
}

if ($Mode -in @('Compile', 'All')) {
    $policyPath = Join-Path $outputPath 'actplane.yaml'
    if (-not (Test-Path -LiteralPath $policyPath -PathType Leaf)) {
        throw "Generated policy is missing: $policyPath"
    }
    Invoke-Docker @(
        'run', '--rm', '--privileged',
        '--mount', "type=bind,source=$outputPath,target=/policy",
        $SandboxImage,
        'compile', '/policy/actplane.yaml', '/policy'
    )
}

if ($Mode -in @('Probe', 'All') -and $ProbeScript) {
    $probePath = Resolve-ExistingFile $ProbeScript 'ProbeScript'
    [void](Assert-InProject $probePath 'ProbeScript')
    Invoke-Docker @(
        'run', '--rm', '--privileged',
        '--mount', "type=bind,source=$outputPath,target=/policy",
        '--mount', "type=bind,source=$probePath,target=/probe/probe.sh,readonly",
        $SandboxImage,
        'probe', '/policy/actplane.yaml', $AgentIdentity,
        '/probe/probe.sh', '/policy/kernel-probe.txt'
    )
}

Write-Output "COLDSTART_DOCKER_PIPELINE_OK mode=$Mode output=$outputPath"
