[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$output = Join-Path $root '.local/actplane-build'
$image = 'actplane-authbench-builder:exec64-packed-v2'
$imageId = docker image inspect $image --format '{{.Id}}'
if ($LASTEXITCODE -or $imageId -ne 'sha256:a57024f15a46f6450b96d23ac15a6b05c361d54c94a7c718104f5939abcb1dab') {
    throw "Missing the tested Docker build toolchain: $image"
}
docker buildx build --output "type=local,dest=$output" $PSScriptRoot
if ($LASTEXITCODE) { throw 'ActPlane source build or compiler tests failed.' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $output 'actplane')
