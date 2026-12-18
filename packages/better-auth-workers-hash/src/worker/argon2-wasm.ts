import argon2Module from "./wasm/argon2.wasm";
import blake2bModule from "./wasm/blake2b.wasm";

const BLAKE2B_MAX_HEAP = 16 * 1024;
const ARGON2_VERSION_HEX = 0x13;
const ARGON2ID_TYPE = 2;

interface Argon2WasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  Hash_SetMemorySize: (totalSize: number) => void;
  Hash_GetBuffer: () => number;
  Hash_Calculate: (
    length: number,
    initParam: number,
    digestParam: number
  ) => void;
}

interface Blake2bWasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  Hash_GetBuffer: () => number;
  Hash_Init: (bits: number) => void;
  Hash_Update: (length: number) => void;
  Hash_Final: (padding: number) => void;
}

export interface Argon2idRawOptions {
  password: Uint8Array;
  salt: Uint8Array;
  secret?: Uint8Array;
  associatedData?: Uint8Array;
  memorySize: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

// One cached Wasm instance per isolate for argon2 and blake2b.
//
// Both modules are pre-compiled WebAssembly.Module imports (Cloudflare Workers
// forbids WebAssembly.compile() from bytes at runtime). Instantiating once
// synchronously and running the entire Argon2id computation without any await
// ensures:
//   1. Concurrent requests in the same isolate cannot interleave mid-hash.
//   2. Peak Wasm linear memory stays at a single hash buffer (e.g. ~19.2 MiB
//      for m=19456) instead of growing per concurrent call.
let argon2Exports: Argon2WasmExports | null = null;
let blake2bExports: Blake2bWasmExports | null = null;
let blake2bBufferOffset = 0;

function getArgon2Exports(): Argon2WasmExports {
  if (argon2Exports === null) {
    const instance = new WebAssembly.Instance(argon2Module, {});
    const exports = instance.exports as Argon2WasmExports;
    // Hash_GetBuffer() initializes the internal heap pointer at a fixed offset
    // before the first Hash_SetMemorySize() call, allowing subsequent calls to
    // reuse the same linear memory without drifting or leaking.
    exports.Hash_GetBuffer();
    argon2Exports = exports;
  }
  return argon2Exports;
}

function getBlake2bExports(): Blake2bWasmExports {
  if (blake2bExports === null) {
    const instance = new WebAssembly.Instance(blake2bModule, {});
    const exports = instance.exports as Blake2bWasmExports;
    blake2bBufferOffset = exports.Hash_GetBuffer();
    blake2bExports = exports;
  }
  return blake2bExports;
}

function getBlake2bHeap(exports: Blake2bWasmExports): Uint8Array {
  return new Uint8Array(
    exports.memory.buffer,
    blake2bBufferOffset,
    BLAKE2B_MAX_HEAP
  );
}

function blake2bInit(exports: Blake2bWasmExports, outputBytes: number): void {
  exports.Hash_Init(outputBytes * 8);
}

function blake2bUpdate(exports: Blake2bWasmExports, data: Uint8Array): void {
  if (data.length === 0) {
    return;
  }
  const heap = getBlake2bHeap(exports);
  let offset = 0;
  while (offset < data.length) {
    const end = Math.min(offset + BLAKE2B_MAX_HEAP, data.length);
    const chunk = data.subarray(offset, end);
    heap.set(chunk, 0);
    exports.Hash_Update(chunk.length);
    offset = end;
  }
}

function blake2bFinal(
  exports: Blake2bWasmExports,
  outputBytes: number
): Uint8Array {
  exports.Hash_Final(0);
  const heap = getBlake2bHeap(exports);
  return heap.slice(0, outputBytes);
}

function le32(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value >>> 0, true);
  return buf;
}

// RFC 9106 Section 3.3 variable-length hash function H'(X, tau).
function blake2bLong(
  exports: Blake2bWasmExports,
  input: Uint8Array,
  outputBytes: number
): Uint8Array {
  const lenBytes = le32(outputBytes);

  if (outputBytes <= 64) {
    blake2bInit(exports, outputBytes);
    blake2bUpdate(exports, lenBytes);
    blake2bUpdate(exports, input);
    return blake2bFinal(exports, outputBytes);
  }

  const r = Math.ceil(outputBytes / 32) - 2;
  const result = new Uint8Array(outputBytes);

  blake2bInit(exports, 64);
  blake2bUpdate(exports, lenBytes);
  blake2bUpdate(exports, input);
  let prev = blake2bFinal(exports, 64);
  result.set(prev.subarray(0, 32), 0);

  for (let i = 1; i < r; i++) {
    blake2bInit(exports, 64);
    blake2bUpdate(exports, prev);
    prev = blake2bFinal(exports, 64);
    result.set(prev.subarray(0, 32), i * 32);
  }

  const remaining = outputBytes - 32 * r;
  blake2bInit(exports, remaining);
  blake2bUpdate(exports, prev);
  const last = blake2bFinal(exports, remaining);
  result.set(last, r * 32);

  prev.fill(0);
  last.fill(0);
  return result;
}

function validateRawOptions(options: Argon2idRawOptions): void {
  if (!Number.isInteger(options.iterations) || options.iterations < 1) {
    throw new Error("iterations must be a positive integer");
  }
  if (!Number.isInteger(options.parallelism) || options.parallelism < 1) {
    throw new Error("parallelism must be a positive integer");
  }
  if (
    !Number.isInteger(options.memorySize) ||
    options.memorySize < 8 * options.parallelism
  ) {
    throw new Error("memorySize must be an integer >= 8 * parallelism");
  }
  if (
    !Number.isInteger(options.hashLength) ||
    options.hashLength < 4 ||
    options.hashLength > 64
  ) {
    throw new Error("hashLength must be an integer between 4 and 64");
  }
  if (options.salt.length < 8) {
    throw new Error("salt must be at least 8 bytes");
  }
}

/**
 * Returns the current byte length of the cached Argon2 Wasm linear memory,
 * or 0 before the first hash runs in this isolate.
 */
export function getArgon2WasmMemoryBytes(): number {
  return argon2Exports ? argon2Exports.memory.buffer.byteLength : 0;
}

/**
 * Computes raw Argon2id (RFC 9106, v=19) digest bytes synchronously using the
 * isolate's cached Wasm instances.
 */
export function computeArgon2idRaw(options: Argon2idRawOptions): Uint8Array {
  validateRawOptions(options);

  const {password, salt, memorySize, iterations, parallelism, hashLength} =
    options;
  const secret = options.secret ?? new Uint8Array(0);
  const associatedData = options.associatedData ?? new Uint8Array(0);

  const argon2 = getArgon2Exports();
  const blake2b = getBlake2bExports();

  // Last 1024-byte block holds the 24-byte init vector expected by argon2.wasm.
  const totalBytes = memorySize * 1024 + 1024;
  argon2.Hash_SetMemorySize(totalBytes);
  const bufferOffset = argon2.Hash_GetBuffer();
  const argon2Memory = new Uint8Array(
    argon2.memory.buffer,
    bufferOffset,
    totalBytes
  );

  const initVector = new Uint8Array(24);
  const ivView = new DataView(initVector.buffer);
  ivView.setUint32(0, parallelism, true);
  ivView.setUint32(4, hashLength, true);
  ivView.setUint32(8, memorySize, true);
  ivView.setUint32(12, iterations, true);
  ivView.setUint32(16, ARGON2_VERSION_HEX, true);
  ivView.setUint32(20, ARGON2ID_TYPE, true);

  argon2Memory.set(initVector, memorySize * 1024);

  blake2bInit(blake2b, 64);
  blake2bUpdate(blake2b, initVector);
  blake2bUpdate(blake2b, le32(password.length));
  blake2bUpdate(blake2b, password);
  blake2bUpdate(blake2b, le32(salt.length));
  blake2bUpdate(blake2b, salt);
  blake2bUpdate(blake2b, le32(secret.length));
  blake2bUpdate(blake2b, secret);
  blake2bUpdate(blake2b, le32(associatedData.length));
  blake2bUpdate(blake2b, associatedData);
  const h0 = blake2bFinal(blake2b, 64);

  const segmentLength = Math.floor(memorySize / (parallelism * 4));
  const laneLength = segmentLength * 4;
  const blockSeed = new Uint8Array(72);
  blockSeed.set(h0, 0);

  try {
    for (let lane = 0; lane < parallelism; lane++) {
      let position = lane * laneLength;

      blockSeed.set(le32(0), 64);
      blockSeed.set(le32(lane), 68);
      const block0 = blake2bLong(blake2b, blockSeed, 1024);
      argon2Memory.set(block0, position * 1024);
      block0.fill(0);

      position += 1;
      blockSeed.set(le32(1), 64);
      const block1 = blake2bLong(blake2b, blockSeed, 1024);
      argon2Memory.set(block1, position * 1024);
      block1.fill(0);
    }

    argon2.Hash_Calculate(0, memorySize, 0);

    // argon2.wasm writes the 1024-byte final XOR block C at the start of its buffer.
    const finalBlock = argon2Memory.slice(0, 1024);
    try {
      return blake2bLong(blake2b, finalBlock, hashLength);
    } finally {
      finalBlock.fill(0);
    }
  } finally {
    argon2Memory.fill(0);
    initVector.fill(0);
    h0.fill(0);
    blockSeed.fill(0);
    getBlake2bHeap(blake2b).fill(0, 0, 128);
  }
}
