#!/usr/bin/env bash
# Copyright © 2023 OpenIM SDK. All rights reserved.
# Licensed under the GNU Affero General Public License, version 3.
#
# Runs the end-to-end encryption tests of this SDK against the Rust crypto core.
#
# A plain "go test ./..." does not exercise them: every test of the native
# crypto core, of the device identity and of the device enrollment is behind
# the e2ee_cgo build tag, so a default run reports success while those files
# were never compiled. This script is the entry point that does compile them.
#
# It never skips silently. When the crypto core static library is missing, or
# when the system libraries of the crypto core are unknown on this platform,
# it exits with a non-zero status and says what is missing.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRYPTO_CORE="${E2EE_CRYPTO_CORE:-$(cd "$ROOT/.." && pwd)/e2ee-crypto-core}"
LIB="$CRYPTO_CORE/target/release/libe2ee_crypto_core.a"

if [ ! -f "$LIB" ] && [ "${1:-}" = "--build" ]; then
    echo "===========> Building the crypto core in $CRYPTO_CORE"
    (cd "$CRYPTO_CORE" && cargo build --release --locked)
fi
if [ ! -f "$LIB" ]; then
    echo "the crypto core static library is missing: $LIB" >&2
    echo "build it with 'cargo build --release --locked' in $CRYPTO_CORE, or run this script with --build" >&2
    exit 2
fi

if [ -n "${E2EE_EXTRA_LDFLAGS:-}" ]; then
    SYSTEM_LIBS="$E2EE_EXTRA_LDFLAGS"
else
    echo "the system libraries of the crypto core on this platform are not known to this script;" >&2
    echo "set E2EE_EXTRA_LDFLAGS and run again" >&2
    exit 2
fi

export CGO_ENABLED=1
export CGO_LDFLAGS="$LIB $SYSTEM_LIBS"
export GOFLAGS=-mod=readonly

echo "===========> Running the e2ee_cgo tests"
echo "  crypto core : $CRYPTO_CORE"

cd "$ROOT"
go test -tags e2ee_cgo -count=1 \
    ./pkg/crypto/... \
    ./pkg/identity/... \
    ./pkg/devicesig/... \
    ./pkg/deviceapi/... \
    ./pkg/deviceenroll/... \
    ./open_im_sdk/...

echo "===========> the e2ee_cgo tests passed"
