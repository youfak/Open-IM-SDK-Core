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
 *
 * The Ed25519 operations return { status: number, handle: number } when they
 * create a key, and { status: number, data: Uint8Array } otherwise. The 64 bit
 * key handle stays inside this bridge; the Go side only ever sees a small
 * opaque id, so a private key never becomes reachable from Go.
 */

const HOST_MODULE = "e2ee_host";
const TAG_LEN = 16;

// Ed25519 lengths and the one status code the bridge itself can produce.
const ED25519_SEED_LEN = 32;
const ED25519_PUBLIC_KEY_LEN = 32;
const ED25519_SIGNATURE_LEN = 64;
const E2EE_ERR_INVALID_HANDLE = -10;
const E2EE_ERR_BUFFER_TOO_SMALL = -2;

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

  // ---- Ed25519 device identity keys (ADR 0004) ---------------------------
  //
  // A key lives inside the wasm module and is addressed by a 64 bit handle. A
  // JavaScript number cannot hold it, and the private key must not become
  // reachable from the Go side, so the bridge keeps the handle in a Map and
  // hands the Go side a small opaque id instead.
  //
  // The seed is the only private value that ever crosses out of the module, and
  // only through ed25519ExportSeed, which exists for the secure storage adapter
  // alone. The caller owns the returned copy and must wipe it.
  const handles = new Map();
  let nextHandleId = 1;

  // makeBuffers tracks every wasm buffer of one call so that all of them are
  // zeroed and released on every path, including a thrown exception.
  function makeBuffers() {
    const list = [];
    return {
      put(bytes) {
        if (bytes.length === 0) {
          return 0;
        }
        const ptr = alloc(bytes.length);
        list.push([ptr, bytes.length]);
        writeIn(ptr, bytes);
        return ptr;
      },
      reserve(len) {
        const ptr = alloc(len);
        list.push([ptr, len]);
        return ptr;
      },
      release() {
        for (const [ptr, len] of list) {
          wipe(ptr, len);
          dealloc(ptr, len);
        }
        list.length = 0;
      },
    };
  }

  function readUint32(ptr) {
    return new DataView(memory.buffer).getUint32(ptr, true);
  }

  function readHandle(ptr) {
    return new DataView(memory.buffer).getBigUint64(ptr, true);
  }

  function registerHandle(ptr) {
    const raw = readHandle(ptr);
    const id = nextHandleId++;
    handles.set(id, raw);
    return id;
  }

  function ed25519Keygen() {
    const b = makeBuffers();
    const handlePtr = b.reserve(8);
    try {
      const status = exports.e2ee_core_ed25519_keygen(handlePtr);
      if (status !== 0) {
        return { status, handle: 0 };
      }
      return { status: 0, handle: registerHandle(handlePtr) };
    } finally {
      b.release();
    }
  }

  function ed25519KeyFromSeed(seed) {
    const b = makeBuffers();
    const seedPtr = b.put(seed);
    const handlePtr = b.reserve(8);
    try {
      const status = exports.e2ee_core_ed25519_key_from_seed(
        seedPtr, seed.length, handlePtr);
      if (status !== 0) {
        return { status, handle: 0 };
      }
      return { status: 0, handle: registerHandle(handlePtr) };
    } finally {
      b.release();
    }
  }

  function ed25519PublicKey(id) {
    const raw = handles.get(id);
    if (raw === undefined) {
      return { status: E2EE_ERR_INVALID_HANDLE, data: new Uint8Array(0) };
    }
    const b = makeBuffers();
    const outPtr = b.reserve(ED25519_PUBLIC_KEY_LEN);
    const lenPtr = b.reserve(4);
    try {
      const status = exports.e2ee_core_ed25519_public_key(
        raw, outPtr, ED25519_PUBLIC_KEY_LEN, lenPtr);
      if (status !== 0) {
        return { status, data: new Uint8Array(0) };
      }
      const outLen = readUint32(lenPtr);
      if (outLen > ED25519_PUBLIC_KEY_LEN) {
        return { status: E2EE_ERR_BUFFER_TOO_SMALL, data: new Uint8Array(0) };
      }
      return { status: 0, data: readOut(outPtr, outLen) };
    } finally {
      b.release();
    }
  }

  function ed25519Sign(id, message) {
    const raw = handles.get(id);
    if (raw === undefined) {
      return { status: E2EE_ERR_INVALID_HANDLE, data: new Uint8Array(0) };
    }
    const b = makeBuffers();
    const msgPtr = b.put(message);
    const outPtr = b.reserve(ED25519_SIGNATURE_LEN);
    const lenPtr = b.reserve(4);
    try {
      const status = exports.e2ee_core_ed25519_sign(
        raw, msgPtr, message.length, outPtr, ED25519_SIGNATURE_LEN, lenPtr);
      if (status !== 0) {
        return { status, data: new Uint8Array(0) };
      }
      const outLen = readUint32(lenPtr);
      if (outLen > ED25519_SIGNATURE_LEN) {
        return { status: E2EE_ERR_BUFFER_TOO_SMALL, data: new Uint8Array(0) };
      }
      return { status: 0, data: readOut(outPtr, outLen) };
    } finally {
      b.release();
    }
  }

  function ed25519ExportSeed(id) {
    const raw = handles.get(id);
    if (raw === undefined) {
      return { status: E2EE_ERR_INVALID_HANDLE, data: new Uint8Array(0) };
    }
    const b = makeBuffers();
    const outPtr = b.reserve(ED25519_SEED_LEN);
    const lenPtr = b.reserve(4);
    try {
      const status = exports.e2ee_core_ed25519_export_seed(
        raw, outPtr, ED25519_SEED_LEN, lenPtr);
      if (status !== 0) {
        return { status, data: new Uint8Array(0) };
      }
      const outLen = readUint32(lenPtr);
      if (outLen > ED25519_SEED_LEN) {
        return { status: E2EE_ERR_BUFFER_TOO_SMALL, data: new Uint8Array(0) };
      }
      return { status: 0, data: readOut(outPtr, outLen) };
    } finally {
      b.release();
    }
  }

  function ed25519KeyRelease(id) {
    const raw = handles.get(id);
    if (raw === undefined) {
      return { status: E2EE_ERR_INVALID_HANDLE, data: new Uint8Array(0) };
    }
    const status = exports.e2ee_core_ed25519_key_release(raw);
    if (status === 0) {
      handles.delete(id);
    }
    return { status, data: new Uint8Array(0) };
  }

  function ed25519Verify(publicKey, message, signature) {
    const b = makeBuffers();
    const pkPtr = b.put(publicKey);
    const msgPtr = b.put(message);
    const sigPtr = b.put(signature);
    try {
      const status = exports.e2ee_core_ed25519_verify(
        pkPtr, publicKey.length,
        msgPtr, message.length,
        sigPtr, signature.length);
      return { status, data: new Uint8Array(0) };
    } finally {
      b.release();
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
    ed25519Keygen,
    ed25519KeyFromSeed,
    ed25519PublicKey,
    ed25519Sign,
    ed25519ExportSeed,
    ed25519KeyRelease,
    ed25519Verify,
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
