"use strict";
/*
 * Bridge between the Go WASM build of Open-IM SDK Core and the Rust
 * e2ee-crypto-core wasm32 module.
 *
 * The Rust module has exactly one host import, e2ee_host.e2ee_host_random_fill,
 * because wasm32-unknown-unknown has no ambient entropy source. This bridge
 * supplies it from crypto.getRandomValues. A module instantiated without that
 * import fails at instantiation time; it never silently produces predictable
 * bytes.
 *
 * All buffers are allocated inside the Rust module with e2ee_core_alloc and
 * released with e2ee_core_dealloc using the same length. Input buffers are
 * zeroed before they are released, so a key or a plaintext does not linger in
 * wasm memory. Output buffers are copied out before the memory is released.
 *
 * Every operation returns { status: number, data: Uint8Array }. On a non-zero
 * status the data is always empty, so a failed open can never leak a partial
 * plaintext to the Go side.
 */

const HOST_MODULE = "e2ee_host";
const TAG_LEN = 16;

let memory = null;

function hostImports() {
  return {
    [HOST_MODULE]: {
      // Must write exactly len bytes and return 0, or return a non-zero status
      // without writing anything (see e2ee-crypto-core/src/rng.rs).
      e2ee_host_random_fill(ptr, len) {
        try {
          if (len === 0) {
            return 0;
          }
          const view = new Uint8Array(memory.buffer, ptr, len);
          globalThis.crypto.getRandomValues(view);
          return 0;
        } catch (err) {
          return 1;
        }
      },
    },
  };
}

function createBridge(instance) {
  const exports = instance.exports;
  memory = exports.memory;

  const alloc = (len) => exports.e2ee_core_alloc(len);
  const dealloc = (ptr, len) => exports.e2ee_core_dealloc(ptr, len);
  const view = (ptr, len) => new Uint8Array(memory.buffer, ptr, len);

  function writeIn(ptr, bytes) {
    if (bytes.length === 0) {
      return;
    }
    view(ptr, bytes.length).set(bytes);
  }

  function readOut(ptr, len) {
    if (len === 0) {
      return new Uint8Array(0);
    }
    return view(ptr, len).slice();
  }

  function wipe(ptr, len) {
    if (len === 0) {
      return;
    }
    view(ptr, len).fill(0);
  }

  // aead runs one seal or open call. outCapRequired may be 0, in which case a
  // one byte buffer is still allocated because the library rejects a null
  // output pointer.
  function aead(exportName, key, nonce, aad, input, outCapRequired) {
    const buffers = [];

    const put = (bytes) => {
      if (bytes.length === 0) {
        return 0;
      }
      const ptr = alloc(bytes.length);
      buffers.push([ptr, bytes.length]);
      writeIn(ptr, bytes);
      return ptr;
    };

    const keyPtr = put(key);
    const noncePtr = put(nonce);
    const aadPtr = put(aad);
    const inputPtr = put(input);

    const outCap = Math.max(1, outCapRequired);
    const outPtr = alloc(outCap);
    buffers.push([outPtr, outCap]);

    const lenPtr = alloc(4);
    buffers.push([lenPtr, 4]);

    let status = 0;
    let data = new Uint8Array(0);
    try {
      status = exports[exportName](
        keyPtr, key.length,
        noncePtr, nonce.length,
        aadPtr, aad.length,
        inputPtr, input.length,
        outPtr, outCap,
        lenPtr,
      );
      if (status === 0) {
        const outLen = new DataView(memory.buffer).getUint32(lenPtr, true);
        if (outLen > outCap) {
          status = -2;
        } else {
          data = readOut(outPtr, outLen);
        }
      }
      return { status, data };
    } finally {
      for (const [ptr, len] of buffers) {
        wipe(ptr, len);
        dealloc(ptr, len);
      }
    }
  }

  function seal(key, nonce, aad, plaintext) {
    return aead("e2ee_core_aead_seal", key, nonce, aad, plaintext, plaintext.length + TAG_LEN);
  }

  function open(key, nonce, aad, ciphertext) {
    const required = Math.max(0, ciphertext.length - TAG_LEN);
    return aead("e2ee_core_aead_open", key, nonce, aad, ciphertext, required);
  }

  function randomFill(n) {
    if (n === 0) {
      return { status: 0, data: new Uint8Array(0) };
    }
    const ptr = alloc(n);
    let status = 0;
    let data = new Uint8Array(0);
    try {
      status = exports.e2ee_core_random_fill(ptr, n);
      if (status === 0) {
        data = readOut(ptr, n);
      }
      return { status, data };
    } finally {
      wipe(ptr, n);
      dealloc(ptr, n);
    }
  }

  function version() {
    const cap = 64;
    const ptr = alloc(cap);
    try {
      const written = exports.e2ee_core_version(ptr, cap);
      if (written < 0) {
        return { status: written, data: new Uint8Array(0) };
      }
      return { status: 0, data: readOut(ptr, written) };
    } finally {
      wipe(ptr, cap);
      dealloc(ptr, cap);
    }
  }

  return {
    abiVersion: () => exports.e2ee_core_abi_version(),
    version,
    seal,
    open,
    randomFill,
  };
}

async function setupFromBytes(bytes) {
  const result = await WebAssembly.instantiate(bytes, hostImports());
  const bridge = createBridge(result.instance);
  globalThis.e2eeCrypto = bridge;
  return bridge;
}

async function setupFromResponse(response) {
  const result = await WebAssembly.instantiateStreaming(response, hostImports());
  const bridge = createBridge(result.instance);
  globalThis.e2eeCrypto = bridge;
  return bridge;
}

async function setupFromFile(path) {
  const fs = require("fs");
  return setupFromBytes(fs.readFileSync(path));
}

const api = { createBridge, setupFromBytes, setupFromResponse, setupFromFile };

if (typeof module !== "undefined" && module.exports) {
  module.exports = api;
}
globalThis.e2eeCryptoBridge = api;
