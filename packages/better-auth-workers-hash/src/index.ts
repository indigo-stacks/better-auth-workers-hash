import {verifyPassword as verifyBetterAuthScrypt} from "better-auth/crypto";
import {
  BINDING_HASH_RE,
  PBKDF2_SHA256_PREFIX,
  PBKDF2_SHA512_ITERATIONS,
  PBKDF2_SHA512_PREFIX,
  WORKERS_PBKDF2_MAX_ITERATIONS,
  assertValidPbkdf2Iterations,
  hashPbkdf2Sha512,
  isBindingHash,
  parsePbkdf2Hash,
  verifyPbkdf2Hash
} from "./pbkdf2.js";
import {constantTimeEqual} from "./timing-safe.js";
import type {
  PasswordHasher,
  PasswordHasherBinding,
  PasswordHasherOptions,
  RehashEvent
} from "./types.js";

const LEGACY_SCRYPT_RE = /^[0-9a-f]+:[0-9a-f]+$/i;

/**
 * Returns true when `hash` does not match the active target format and
 * parameters (for example a legacy scrypt or `$pbkdf2$` SHA-256 hash, a
 * `$pbkdf2-sha512$` hash with a different iteration count, or a PBKDF2 hash
 * when an external `binding` is configured). With a `binding`, Argon2id
 * hashes are checked by `binding.needsRehash()`, which detects retired pepper
 * versions and outdated parameters.
 */
export async function needsRehash(
  hash: string,
  options: Pick<PasswordHasherOptions, "binding" | "iterations"> = {}
): Promise<boolean> {
  if (options.binding) {
    if (!isBindingHash(hash)) {
      return true;
    }
    return options.binding.needsRehash(hash);
  }

  const targetIterations = assertValidPbkdf2Iterations(
    options.iterations ?? PBKDF2_SHA512_ITERATIONS
  );
  const parsed = parsePbkdf2Hash(hash);
  if (!parsed) {
    return true;
  }

  return (
    parsed.algorithm !== "SHA-512" || parsed.iterations !== targetIterations
  );
}

/**
 * Creates a `{ hash, verify }` password hasher compatible with Better Auth's
 * `emailAndPassword.password` option.
 *
 * Defaults to Web Crypto PBKDF2-HMAC-SHA512 at 100,000 iterations
 * (`$pbkdf2-sha512$100000$<saltHex>$<hashHex>`), while continuing to verify
 * legacy `$pbkdf2$` (SHA-256) and Better Auth scrypt (`<saltHex>:<keyHex>`)
 * hashes. Pass `binding` to delegate new hashes and `p<version>:$argon2id$…`
 * verification to a Worker RPC binding, and `onRehash` to upgrade outdated hashes on login.
 */
export function createPasswordHasher(
  options: PasswordHasherOptions = {}
): PasswordHasher {
  const {binding, onRehash, onRehashError} = options;
  const iterations = assertValidPbkdf2Iterations(
    options.iterations ?? PBKDF2_SHA512_ITERATIONS
  );

  async function hash(password: string): Promise<string> {
    if (binding) {
      return binding.hash(password);
    }
    return hashPbkdf2Sha512(password, iterations);
  }

  async function verifyRaw(password: string, stored: string): Promise<boolean> {
    if (!stored) {
      return false;
    }

    if (
      stored.startsWith(PBKDF2_SHA512_PREFIX) ||
      stored.startsWith(PBKDF2_SHA256_PREFIX)
    ) {
      return verifyPbkdf2Hash(password, stored);
    }

    if (isBindingHash(stored)) {
      if (!binding) {
        return false;
      }
      try {
        return await binding.verify(password, stored);
      } catch {
        return false;
      }
    }

    // Legacy Better Auth default scrypt format: `<saltHex>:<keyHex>`.
    // Gate on shape before delegating because `better-auth/crypto` throws on
    // inputs without a valid `salt:key` pair.
    if (LEGACY_SCRYPT_RE.test(stored)) {
      try {
        return await verifyBetterAuthScrypt({password, hash: stored});
      } catch {
        return false;
      }
    }

    return false;
  }

  async function verify(data: {
    hash: string;
    password: string;
  }): Promise<boolean> {
    const {password, hash: stored} = data;
    if (typeof password !== "string" || typeof stored !== "string") {
      return false;
    }

    const valid = await verifyRaw(password, stored);
    if (!valid) {
      return false;
    }

    if (onRehash) {
      try {
        if (!(await needsRehash(stored, {binding, iterations}))) {
          return true;
        }
        const newHash = await hash(password);
        await onRehash({oldHash: stored, newHash});
      } catch (error) {
        onRehashError?.(error, stored);
      }
    }

    return true;
  }

  return {hash, verify};
}

export {
  BINDING_HASH_RE,
  PBKDF2_SHA256_PREFIX,
  PBKDF2_SHA512_ITERATIONS,
  PBKDF2_SHA512_PREFIX,
  WORKERS_PBKDF2_MAX_ITERATIONS,
  constantTimeEqual,
  isBindingHash
};

export type {
  PasswordHasher,
  PasswordHasherBinding,
  PasswordHasherOptions,
  RehashEvent
};
