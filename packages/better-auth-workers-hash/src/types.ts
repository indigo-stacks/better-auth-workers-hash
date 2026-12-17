/**
 * RPC service binding interface for delegating password hashing and
 * verification to an external Worker (for example a Wasm or Container
 * Argon2id hasher).
 */
export interface PasswordHasherBinding {
  /** Returns a new `p<version>:$argon2id$…` hash. */
  hash(password: string): Promise<string>;
  /** Verifies `password` against a `p<version>:$argon2id$…` hash. */
  verify(password: string, storedHash: string): Promise<boolean>;
  /**
   * Returns true when the hash uses a retired pepper version or outdated
   * Argon2id parameters.
   */
  needsRehash(storedHash: string): Promise<boolean>;
}

/**
 * Payload passed to `onRehash` when `verify()` succeeds against an outdated
 * hash format or parameter set.
 */
export interface RehashEvent {
  oldHash: string;
  newHash: string;
}

/**
 * Options for `createPasswordHasher()`.
 */
export interface PasswordHasherOptions {
  /**
   * Optional RPC service binding for external hashing (e.g. Argon2id).
   * When provided, `hash()` delegates to `binding.hash()`, and
   * `p<version>:$argon2id$…` hashes are verified via `binding.verify()`.
   */
  binding?: PasswordHasherBinding;

  /**
   * PBKDF2-HMAC-SHA512 iteration count used for new hashes when no `binding`
   * is configured. Defaults to `PBKDF2_SHA512_ITERATIONS` (100,000, the
   * Cloudflare Workers runtime maximum).
   *
   * Throws a `RangeError` if not an integer between 1 and 100,000.
   */
  iterations?: number;

  /**
   * Optional callback invoked after `verify()` succeeds against an outdated
   * hash so the application can persist the upgraded hash.
   *
   * Because Better Auth only passes `{ hash, password }` to `verify()`,
   * applications typically match on the previous hash (unique per salt):
   * `UPDATE account SET password = :newHash WHERE password = :oldHash`.
   */
  onRehash?: (event: RehashEvent) => void | Promise<void>;

  /**
   * Optional handler called if generating or persisting a rehashed password
   * throws. Rehash errors never cause a valid password check to fail.
   */
  onRehashError?: (error: unknown, oldHash: string) => void;
}

/**
 * Shape expected by Better Auth's `emailAndPassword.password` option.
 */
export interface PasswordHasher {
  hash: (password: string) => Promise<string>;
  verify: (data: {hash: string; password: string}) => Promise<boolean>;
}
