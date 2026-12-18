import {describe, expect, it} from "vitest";
import {
  computeArgon2idRaw,
  getArgon2WasmMemoryBytes
} from "@indigo-stacks/better-auth-workers-hash/worker";
import {
  DEFAULT_ARGON2_PROFILE,
  formatStoredHash
} from "@indigo-stacks/better-auth-workers-hash/worker";

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("computeArgon2idRaw (Wasm)", () => {
  it("matches the RFC 9106 Section 5.3 Argon2id test vector", () => {
    const tag = computeArgon2idRaw({
      password: new Uint8Array(32).fill(0x01),
      salt: new Uint8Array(16).fill(0x02),
      secret: new Uint8Array(8).fill(0x03),
      associatedData: new Uint8Array(12).fill(0x04),
      parallelism: 4,
      hashLength: 32,
      memorySize: 32,
      iterations: 3
    });

    expect(toHex(tag)).toBe(
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
  });

  it("matches hash-wasm@4.13.0 encoded PHC output for the 19 MiB/t=2/p=1 keyed profile", () => {
    const encoder = new TextEncoder();
    const salt = new Uint8Array(16).fill(0x5a);
    const digest = computeArgon2idRaw({
      password: encoder.encode("reference-password"),
      salt,
      secret: encoder.encode("reference-pepper-secret-32-bytes"),
      memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
      iterations: DEFAULT_ARGON2_PROFILE.iterations,
      parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
      hashLength: DEFAULT_ARGON2_PROFILE.hashLength
    });

    const formatted = formatStoredHash({
      pepperVersion: 1,
      memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
      iterations: DEFAULT_ARGON2_PROFILE.iterations,
      parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
      salt,
      hash: digest
    });

    expect(formatted).toBe(
      "p1:$argon2id$v=19$m=19456,t=2,p=1$WlpaWlpaWlpaWlpaWlpaWg$T42dnZnDvatQbVSv8En+mHIV0P174NA2YchCn4AaUZo"
    );
  });

  it("reuses a single Wasm instance and linear memory across repeated 19 MiB hashes", () => {
    const encoder = new TextEncoder();
    const salt = new Uint8Array(16).fill(0x42);
    const secret = encoder.encode("test-pepper-secret-for-memory-reuse");

    const first = computeArgon2idRaw({
      password: encoder.encode("password-1"),
      salt,
      secret,
      memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
      iterations: DEFAULT_ARGON2_PROFILE.iterations,
      parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
      hashLength: DEFAULT_ARGON2_PROFILE.hashLength
    });

    const memoryAfterFirst = getArgon2WasmMemoryBytes();
    // 19456 KiB + overhead should stay near ~20 MiB, well below 128 MiB.
    expect(memoryAfterFirst).toBeGreaterThanOrEqual(19456 * 1024);
    expect(memoryAfterFirst).toBeLessThan(24 * 1024 * 1024);

    for (let i = 0; i < 4; i++) {
      const digest = computeArgon2idRaw({
        password: encoder.encode(`password-${i + 2}`),
        salt,
        secret,
        memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
        iterations: DEFAULT_ARGON2_PROFILE.iterations,
        parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
        hashLength: DEFAULT_ARGON2_PROFILE.hashLength
      });
      expect(digest.byteLength).toBe(32);
      expect(getArgon2WasmMemoryBytes()).toBe(memoryAfterFirst);
    }

    // Re-running the first input after other calls must produce the exact same bytes.
    const repeat = computeArgon2idRaw({
      password: encoder.encode("password-1"),
      salt,
      secret,
      memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
      iterations: DEFAULT_ARGON2_PROFILE.iterations,
      parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
      hashLength: DEFAULT_ARGON2_PROFILE.hashLength
    });
    expect(toHex(repeat)).toBe(toHex(first));
    expect(getArgon2WasmMemoryBytes()).toBe(memoryAfterFirst);
  });

  it("produces different digests when the secret pepper changes", () => {
    const encoder = new TextEncoder();
    const salt = new Uint8Array(16).fill(0x11);
    const base = {
      password: encoder.encode("same-password"),
      salt,
      memorySize: 64,
      iterations: 2,
      parallelism: 1,
      hashLength: 32
    };

    const withPepperA = computeArgon2idRaw({
      ...base,
      secret: encoder.encode("pepper-a-0123456789")
    });
    const withPepperB = computeArgon2idRaw({
      ...base,
      secret: encoder.encode("pepper-b-0123456789")
    });

    expect(toHex(withPepperA)).not.toBe(toHex(withPepperB));
  });

  it("rejects invalid raw Argon2id parameters", () => {
    const salt = new Uint8Array(16).fill(1);
    const password = new Uint8Array([1, 2, 3]);

    expect(() =>
      computeArgon2idRaw({
        password,
        salt,
        memorySize: 4,
        iterations: 2,
        parallelism: 1,
        hashLength: 32
      })
    ).toThrow(/memorySize/);

    expect(() =>
      computeArgon2idRaw({
        password,
        salt,
        memorySize: 64,
        iterations: 0,
        parallelism: 1,
        hashLength: 32
      })
    ).toThrow(/iterations/);

    expect(() =>
      computeArgon2idRaw({
        password,
        salt: new Uint8Array(4),
        memorySize: 64,
        iterations: 1,
        parallelism: 1,
        hashLength: 32
      })
    ).toThrow(/salt/);
  });
});
