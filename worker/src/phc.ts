export const ARGON2_VERSION = 19;

export interface Argon2Profile {
  readonly memorySize: number;
  readonly iterations: number;
  readonly parallelism: number;
  readonly hashLength: number;
  readonly saltLength: number;
}

/**
 * Default OWASP Argon2id profile for Cloudflare Workers: 19 MiB, t=2, p=1.
 */
export const DEFAULT_ARGON2_PROFILE: Argon2Profile = {
  memorySize: 19456,
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
  saltLength: 16
} as const;

export const OWASP_PROFILES = {
  "19mib": DEFAULT_ARGON2_PROFILE,
  "46mib": {
    memorySize: 47104,
    iterations: 1,
    parallelism: 1,
    hashLength: 32,
    saltLength: 16
  },
  "12mib": {
    memorySize: 12288,
    iterations: 3,
    parallelism: 1,
    hashLength: 32,
    saltLength: 16
  }
} as const satisfies Record<string, Argon2Profile>;

export type OwaspProfileName = keyof typeof OWASP_PROFILES;

export const VERIFY_PARAM_BOUNDS = {
  minMemorySize: 8,
  maxMemorySize: 65536,
  minIterations: 1,
  maxIterations: 20,
  minParallelism: 1,
  maxParallelism: 4,
  minHashLength: 16,
  maxHashLength: 64,
  minSaltLength: 8,
  maxSaltLength: 64
} as const;

export const MAX_PASSWORD_BYTES = 4096;

export interface ParsedStoredHash {
  pepperVersion: number;
  phc: string;
  version: number;
  memorySize: number;
  iterations: number;
  parallelism: number;
  salt: Uint8Array;
  hash: Uint8Array;
}

export interface FormatStoredHashInput {
  pepperVersion: number;
  memorySize: number;
  iterations: number;
  parallelism: number;
  salt: Uint8Array;
  hash: Uint8Array;
}

const STORED_HASH_PATTERN =
  /^p([1-9][0-9]*):(\$argon2id\$v=19\$m=([1-9][0-9]*),t=([1-9][0-9]*),p=([1-9][0-9]*)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+))$/;

export function encodePhcBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/=+$/, "");
}

export function decodePhcBase64(encoded: string): Uint8Array | null {
  if (
    encoded.length === 0 ||
    encoded.length % 4 === 1 ||
    !/^[A-Za-z0-9+/]+$/.test(encoded)
  ) {
    return null;
  }

  const padded = encoded + "=".repeat((4 - (encoded.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    // Reject non-canonical trailing bits so every valid byte sequence has one encoding.
    if (encodePhcBase64(bytes) !== encoded) {
      return null;
    }
    return bytes;
  } catch {
    return null;
  }
}

export function formatStoredHash(input: FormatStoredHashInput): string {
  if (!Number.isInteger(input.pepperVersion) || input.pepperVersion < 1) {
    throw new Error("pepperVersion must be a positive integer");
  }
  const saltB64 = encodePhcBase64(input.salt);
  const hashB64 = encodePhcBase64(input.hash);
  return `p${input.pepperVersion}:$argon2id$v=${ARGON2_VERSION}$m=${input.memorySize},t=${input.iterations},p=${input.parallelism}$${saltB64}$${hashB64}`;
}

export function parseStoredHash(storedHash: string): ParsedStoredHash | null {
  if (typeof storedHash !== "string" || storedHash.length > 512) {
    return null;
  }

  const match = STORED_HASH_PATTERN.exec(storedHash);
  if (!match) {
    return null;
  }

  const pepperVersion = Number(match[1]);
  const phc = match[2];
  const memorySize = Number(match[3]);
  const iterations = Number(match[4]);
  const parallelism = Number(match[5]);

  if (
    !Number.isSafeInteger(pepperVersion) ||
    !Number.isSafeInteger(memorySize) ||
    !Number.isSafeInteger(iterations) ||
    !Number.isSafeInteger(parallelism)
  ) {
    return null;
  }

  if (
    parallelism < VERIFY_PARAM_BOUNDS.minParallelism ||
    parallelism > VERIFY_PARAM_BOUNDS.maxParallelism ||
    iterations < VERIFY_PARAM_BOUNDS.minIterations ||
    iterations > VERIFY_PARAM_BOUNDS.maxIterations ||
    memorySize < Math.max(VERIFY_PARAM_BOUNDS.minMemorySize, 8 * parallelism) ||
    memorySize > VERIFY_PARAM_BOUNDS.maxMemorySize
  ) {
    return null;
  }

  const salt = decodePhcBase64(match[6]);
  const hash = decodePhcBase64(match[7]);
  if (!salt || !hash) {
    return null;
  }

  if (
    salt.length < VERIFY_PARAM_BOUNDS.minSaltLength ||
    salt.length > VERIFY_PARAM_BOUNDS.maxSaltLength ||
    hash.length < VERIFY_PARAM_BOUNDS.minHashLength ||
    hash.length > VERIFY_PARAM_BOUNDS.maxHashLength
  ) {
    return null;
  }

  return {
    pepperVersion,
    phc,
    version: ARGON2_VERSION,
    memorySize,
    iterations,
    parallelism,
    salt,
    hash
  };
}
