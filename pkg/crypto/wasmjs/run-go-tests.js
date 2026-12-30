"use strict";
/*
 * Runs a Go js/wasm test binary with the e2ee-crypto-core bridge installed.
 *
 * Usage (through go test -exec):
 *   node run-go-tests.js <go test binary> [test flags]
 *
 * It mirrors $GOROOT/lib/wasm/wasm_exec_node.js, with one addition: the Rust
 * module is instantiated and globalThis.e2eeCrypto is installed before the Go
 * program starts.
 *
 * Environment:
 *   GOROOT              Go installation (required when not set by go test)
 *   E2EE_CRYPTO_WASM    path to e2ee_crypto_core.wasm
 */

const fs = require("fs");
const os = require("os");
const path = require("path");

globalThis.require = require;
globalThis.fs = fs;
globalThis.path = path;
globalThis.TextEncoder = require("util").TextEncoder;
globalThis.TextDecoder = require("util").TextDecoder;
globalThis.performance ??= require("performance");
globalThis.crypto ??= require("crypto");

if (process.argv.length < 3) {
  console.error("usage: run-go-tests.js [wasm binary] [arguments]");
  process.exit(1);
}

const goroot = process.env.GOROOT;
if (!goroot) {
  console.error("GOROOT must be set");
  process.exit(1);
}

require(path.join(goroot, "lib", "wasm", "wasm_exec.js"));

const bridge = require("./e2ee-crypto.js");

const wasmPath =
  process.env.E2EE_CRYPTO_WASM ||
  path.resolve(__dirname, "..", "..", "..", "..", "e2ee-crypto-core", "target", "wasm32-unknown-unknown", "release", "e2ee_crypto_core.wasm");

(async () => {
  await bridge.setupFromFile(wasmPath);

  const go = new Go();
  go.argv = process.argv.slice(2);
  go.env = Object.assign({ TMPDIR: os.tmpdir() }, process.env);
  go.exit = process.exit;

  const result = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), go.importObject);
  process.on("exit", (code) => {
    if (code === 0 && !go.exited) {
      go._pendingEvent = { id: 0 };
      go._resume();
    }
  });
  await go.run(result.instance);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
