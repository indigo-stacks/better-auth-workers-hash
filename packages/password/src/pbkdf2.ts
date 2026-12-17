import {constantTimeEqual} from "./timing-safe.js";

/**
 * Deployed Cloudflare Workers throw `NotSupportedError` for any PBKDF2
 * iteration count above 100,000, across both Free and Paid plans.
 * Local runtimes (`wrangler dev`, workerd, Node) do not enforce this cap.
 */
export const WORKERS_PBKDF2_MAX_ITERATIONS = 100_000;

/**
 * Default PBKDF2-HMAC-SHA512 iteration count: the highest value accepted by
 * deployed Cloudflare Workers.
 */
export const PBKDF2_SHA512_ITERATIONS = WORKERS_PBKDF2_MAX_ITERATIONS;

export const PBKDF2_SHA512_PREFIX = "$pbkdf2-sha512$";
export const PBKDF2_SHA256_PREFIX = "$pbkdf2$";

/**
 * Hashes produced by the Argon2id hasher Worker: a pepper version prefix
 * followed by a standard PHC string, for example
 * `p1:$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.
 */
export const BINDING_HASH_RE = /^p[1-9]\d*:\$argon2id\$/;

export function isBindingHash(hash: string): boolean {
  return BINDING_HASH_RE.test(hash);
}

const SALT_LENGTH = 16;
const HASH_LENGTH = 32;
const POSITIVE_INTEGER_RE = /^[1-9]\d*$/;
const HEX_RE = /^[0-9a-f]+$/i;

export type Pbkdf2Algorithm = "SHA-256" | "SHA-512";

export interface ParsedPbkdf2Hash {
  algorithm: Pbkdf2Algorithm;
  iterations: number;
  salt: Uint8Array<ArrayBuffer>;
  hash: Uint8Array<ArrayBuffer>;
}

export function assertValidPbkdf2Iterations(iterations: number): number {
  if (
    !Number.isInteger(iterations) ||
    iterations < 1 ||
    iterations > WORKERS_PBKDF2_MAX_ITERATIONS
  ) {
    throw new RangeError(
      `PBKDF2 iterations must be an integer between 1 and ${WORKERS_PBKDF2_MAX_ITERATIONS} (got ${iterations})`
    );
  }
  return iterations;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    ""
  );
}

function hexToBytes(
  hex: string,
  expectedLength: number
): Uint8Array<ArrayBuffer> | null {
  if (hex.length !== expectedLength * 2 || !HEX_RE.test(hex)) {
    return null;
  }

  const bytes = new Uint8Array(expectedLength);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

async function derivePbkdf2(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  algorithm: Pbkdf2Algorithm
): Promise<Uint8Array<ArrayBuffer>> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: algorithm
    },
    keyMaterial,
    HASH_LENGTH * 8
  );

  return new Uint8Array(bits);
}

export async function hashPbkdf2Sha512(
  password: string,
  iterations: number = PBKDF2_SHA512_ITERATIONS
): Promise<string> {
  assertValidPbkdf2Iterations(iterations);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const derived = await derivePbkdf2(password, salt, iterations, "SHA-512");
  return `${PBKDF2_SHA512_PREFIX}${iterations}$${bytesToHex(salt)}$${bytesToHex(derived)}`;
}

export function parsePbkdf2Hash(stored: string): ParsedPbkdf2Hash | null {
  const parts = stored.split("$");
  if (parts.length !== 5 || parts[0] !== "") {
    return null;
  }

  let algorithm: Pbkdf2Algorithm;
  if (parts[1] === "pbkdf2-sha512") {
    algorithm = "SHA-512";
  } else if (parts[1] === "pbkdf2") {
    algorithm = "SHA-256";
  } else {
    return null;
  }

  const iterationPart = parts[2];
  if (!POSITIVE_INTEGER_RE.test(iterationPart)) {
    return null;
  }

  const iterations = Number(iterationPart);
  if (
    !Number.isSafeInteger(iterations) ||
    iterations < 1 ||
    iterations > WORKERS_PBKDF2_MAX_ITERATIONS
  ) {
    return null;
  }

  const salt = hexToBytes(parts[3], SALT_LENGTH);
  const hash = hexToBytes(parts[4], HASH_LENGTH);
  if (!salt || !hash) {
    return null;
  }

  return {algorithm, iterations, salt, hash};
}

export async function verifyPbkdf2Hash(
  password: string,
  stored: string
): Promise<boolean> {
  try {
    const parsed = parsePbkdf2Hash(stored);
    if (!parsed) {
      return false;
    }

    const derived = await derivePbkdf2(
      password,
      parsed.salt,
      parsed.iterations,
      parsed.algorithm
    );

    return constantTimeEqual(parsed.hash, derived);
  } catch {
    return false;
  }
}
