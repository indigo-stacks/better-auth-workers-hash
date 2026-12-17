import {WorkerEntrypoint} from "cloudflare:workers";
import type {PasswordHasherBinding} from "@indigo-stacks/better-auth-workers-hash";
import {computeArgon2idRaw} from "./argon2-wasm";
import {
  DEFAULT_ARGON2_PROFILE,
  MAX_PASSWORD_BYTES,
  formatStoredHash,
  parseStoredHash,
  type Argon2Profile
} from "./phc";

export const MIN_PEPPER_BYTES = 16;

const textEncoder = new TextEncoder();

/**
 * The RPC contract is defined by `@indigo-stacks/better-auth-workers-hash`, which calls this
 * Worker through a service binding. Implementing that type here makes any
 * drift between the two a type error.
 */
export type PasswordHasherRpc = PasswordHasherBinding;

export interface AppHasherConfig {
  /** Logical app label used only in configuration error messages. */
  readonly app: string;
  /** Pepper version used for newly created hashes. */
  readonly activePepperVersion: number;
  /**
   * Map from pepper version to secret string from Worker env.
   * Keep retired versions here while migrating hashes on login.
   */
  readonly peppers: Readonly<Record<number, string | undefined>>;
  /** Optional Argon2id parameter profile; defaults to 19 MiB, t=2, p=1. */
  readonly profile?: Argon2Profile;
}

function encodePepper(
  app: string,
  version: number,
  rawPepper: string | undefined
): Uint8Array {
  if (typeof rawPepper !== "string" || rawPepper.trim().length === 0) {
    throw new Error(
      `Missing pepper secret for app "${app}" (version ${version})`
    );
  }
  const bytes = textEncoder.encode(rawPepper);
  if (bytes.byteLength < MIN_PEPPER_BYTES) {
    throw new Error(
      `Pepper secret for app "${app}" (version ${version}) must be at least ${MIN_PEPPER_BYTES} bytes`
    );
  }
  return bytes;
}

function resolveActivePepper(config: AppHasherConfig): Uint8Array {
  if (
    !Number.isInteger(config.activePepperVersion) ||
    config.activePepperVersion < 1
  ) {
    throw new Error(
      `Invalid activePepperVersion for app "${config.app}": ${config.activePepperVersion}`
    );
  }
  return encodePepper(
    config.app,
    config.activePepperVersion,
    config.peppers[config.activePepperVersion]
  );
}

function resolvePepperForVersion(
  config: AppHasherConfig,
  version: number
): Uint8Array | null {
  if (!Object.prototype.hasOwnProperty.call(config.peppers, version)) {
    return null;
  }
  return encodePepper(config.app, version, config.peppers[version]);
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(a, b);
}

export function hashWithConfig(
  config: AppHasherConfig,
  password: string,
  profileOverride?: Argon2Profile
): string {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Password must be a non-empty string");
  }
  const passwordBytes = textEncoder.encode(password);
  if (passwordBytes.byteLength > MAX_PASSWORD_BYTES) {
    passwordBytes.fill(0);
    throw new Error(
      `Password exceeds maximum length of ${MAX_PASSWORD_BYTES} bytes`
    );
  }

  const profile = profileOverride ?? config.profile ?? DEFAULT_ARGON2_PROFILE;
  const pepperBytes = resolveActivePepper(config);
  const salt = crypto.getRandomValues(new Uint8Array(profile.saltLength));

  try {
    const digest = computeArgon2idRaw({
      password: passwordBytes,
      salt,
      secret: pepperBytes,
      memorySize: profile.memorySize,
      iterations: profile.iterations,
      parallelism: profile.parallelism,
      hashLength: profile.hashLength
    });

    try {
      return formatStoredHash({
        pepperVersion: config.activePepperVersion,
        memorySize: profile.memorySize,
        iterations: profile.iterations,
        parallelism: profile.parallelism,
        salt,
        hash: digest
      });
    } finally {
      digest.fill(0);
    }
  } finally {
    passwordBytes.fill(0);
    pepperBytes.fill(0);
  }
}

export function verifyWithConfig(
  config: AppHasherConfig,
  password: string,
  storedHash: string
): boolean {
  if (typeof password !== "string" || password.length === 0) {
    return false;
  }
  const passwordBytes = textEncoder.encode(password);
  if (passwordBytes.byteLength > MAX_PASSWORD_BYTES) {
    passwordBytes.fill(0);
    return false;
  }

  const parsed = parseStoredHash(storedHash);
  if (!parsed) {
    passwordBytes.fill(0);
    return false;
  }

  const pepperBytes = resolvePepperForVersion(config, parsed.pepperVersion);
  if (!pepperBytes) {
    passwordBytes.fill(0);
    return false;
  }

  try {
    const derived = computeArgon2idRaw({
      password: passwordBytes,
      salt: parsed.salt,
      secret: pepperBytes,
      memorySize: parsed.memorySize,
      iterations: parsed.iterations,
      parallelism: parsed.parallelism,
      hashLength: parsed.hash.byteLength
    });

    try {
      return constantTimeEqual(derived, parsed.hash);
    } finally {
      derived.fill(0);
    }
  } finally {
    passwordBytes.fill(0);
    pepperBytes.fill(0);
  }
}

export function needsRehashWithConfig(
  config: AppHasherConfig,
  storedHash: string
): boolean {
  const parsed = parseStoredHash(storedHash);
  if (!parsed) {
    return true;
  }
  const profile = config.profile ?? DEFAULT_ARGON2_PROFILE;
  return (
    parsed.pepperVersion !== config.activePepperVersion ||
    parsed.memorySize !== profile.memorySize ||
    parsed.iterations !== profile.iterations ||
    parsed.parallelism !== profile.parallelism ||
    parsed.hash.byteLength !== profile.hashLength ||
    parsed.salt.byteLength < profile.saltLength
  );
}

/**
 * Base Cloudflare Workers RPC entrypoint for an app-scoped password hasher.
 *
 * Each consuming app binds to its own subclass via `"entrypoint"` in its
 * wrangler service binding so the binding configuration — never a caller
 * parameter — selects which pepper secret is used.
 */
export abstract class BasePasswordHasher<Env>
  extends WorkerEntrypoint<Env>
  implements PasswordHasherRpc
{
  protected abstract getConfig(): AppHasherConfig;

  async hash(password: string): Promise<string> {
    return hashWithConfig(this.getConfig(), password);
  }

  async verify(password: string, storedHash: string): Promise<boolean> {
    return verifyWithConfig(this.getConfig(), password, storedHash);
  }

  async needsRehash(storedHash: string): Promise<boolean> {
    return needsRehashWithConfig(this.getConfig(), storedHash);
  }
}
