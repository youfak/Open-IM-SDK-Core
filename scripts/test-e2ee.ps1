# Copyright © 2023 OpenIM SDK. All rights reserved.
# Licensed under the GNU Affero General Public License, version 3.

<#
.SYNOPSIS
    Runs the end-to-end encryption tests of this SDK against the Rust crypto core.

.DESCRIPTION
    A plain "go test ./..." does not exercise them: every test of the native
    crypto core, of the device identity and of the device enrollment is behind
    the e2ee_cgo build tag, so a default run reports success while those files
    were never compiled. This script is the entry point that does compile them.

    It never skips silently. When the crypto core static library is missing, or
    when the system libraries of the crypto core are unknown on this platform,
    it exits with a non-zero status and says what is missing.

.PARAMETER CryptoCore
    Directory of the e2ee-crypto-core crate. Defaults to $env:E2EE_CRYPTO_CORE,
    then to the sibling directory "e2ee-crypto-core".

.PARAMETER Build
    Build the crypto core with "cargo build --release --locked" when the static
    library is missing.

.PARAMETER Packages
    The packages to test. The default covers every package that carries
    e2ee_cgo tests.

.PARAMETER ExtraLDFlags
    System libraries the crypto core needs on this platform. Defaults to
    $env:E2EE_EXTRA_LDFLAGS. Windows needs none beyond the ones this script
    already knows.
#>
[CmdletBinding()]
param(
    [string]$CryptoCore = $env:E2EE_CRYPTO_CORE,
    [switch]$Build,
    [string[]]$Packages = @(
        './pkg/crypto/...',
        './pkg/identity/...',
        './pkg/devicesig/...',
        './pkg/deviceapi/...',
        './pkg/deviceenroll/...',
        './open_im_sdk/...'
    ),
    [string]$ExtraLDFlags = $env:E2EE_EXTRA_LDFLAGS
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CryptoCore)) {
    $CryptoCore = Join-Path (Split-Path -Parent $root) 'e2ee-crypto-core'
}
$lib = Join-Path $CryptoCore 'target/release/libe2ee_crypto_core.a'

if (-not (Test-Path -LiteralPath $lib) -and $Build) {
    Write-Host "===========> Building the crypto core in $CryptoCore"
    Push-Location $CryptoCore
    try {
        & cargo build --release --locked
        if ($LASTEXITCODE -ne 0) {
            Write-Error 'cargo build --release --locked failed'
            exit 2
        }
    }
    finally {
        Pop-Location
    }
}
if (-not (Test-Path -LiteralPath $lib)) {
    Write-Error ("the crypto core static library is missing: $lib`n" +
        "build it with 'cargo build --release --locked' in $CryptoCore, or run this script with -Build")
    exit 2
}

if ($IsWindows) {
    $systemLibs = '-lws2_32 -lbcrypt -luserenv -lntdll'
}
elseif ([string]::IsNullOrWhiteSpace($ExtraLDFlags)) {
    Write-Error ("the system libraries of the crypto core on this platform are not known to this script; " +
        "set E2EE_EXTRA_LDFLAGS (or -ExtraLDFlags) and run again")
    exit 2
}
else {
    $systemLibs = $ExtraLDFlags
}

$env:CGO_ENABLED = '1'
$env:CGO_LDFLAGS = "$lib $systemLibs"
$env:GOFLAGS = '-mod=readonly'

Write-Host "===========> Running the e2ee_cgo tests"
Write-Host ("  crypto core : " + $CryptoCore)
Write-Host ("  packages    : " + ($Packages -join ' '))

Push-Location $root
try {
    & go test -tags e2ee_cgo -count=1 @Packages
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}

if ($code -ne 0) {
    Write-Error "the e2ee_cgo tests failed with exit code $code"
    exit $code
}
Write-Host '===========> the e2ee_cgo tests passed'
