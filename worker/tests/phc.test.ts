import {describe, expect, it} from "vitest";
import {
  DEFAULT_ARGON2_PROFILE,
  decodePhcBase64,
  encodePhcBase64,
  formatStoredHash,
  parseStoredHash
} from "@indigo-stacks/better-auth-workers-hash/worker";

describe("PHC string formatting and parsing", () => {
  const sampleSalt = new Uint8Array(16).map((_, i) => i + 1);
  const sampleHash = new Uint8Array(32).map((_, i) => i + 33);

  it("round-trips a versioned PHC hash string", () => {
    const formatted = formatStoredHash({
      pepperVersion: 1,
      memorySize: DEFAULT_ARGON2_PROFILE.memorySize,
      iterations: DEFAULT_ARGON2_PROFILE.iterations,
      parallelism: DEFAULT_ARGON2_PROFILE.parallelism,
      salt: sampleSalt,
      hash: sampleHash
    });

    expect(formatted).toMatch(
      /^p1:\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/
    );

    const parsed = parseStoredHash(formatted);
    expect(parsed).not.toBeNull();
    expect(parsed?.pepperVersion).toBe(1);
    expect(parsed?.version).toBe(19);
    expect(parsed?.memorySize).toBe(19456);
    expect(parsed?.iterations).toBe(2);
    expect(parsed?.parallelism).toBe(1);
    expect(parsed?.salt).toEqual(sampleSalt);
    expect(parsed?.hash).toEqual(sampleHash);
    expect(parsed?.phc).toBe(formatted.slice("p1:".length));
  });

  it("rejects malformed, legacy, and out-of-bounds stored hashes", () => {
    const valid = formatStoredHash({
      pepperVersion: 1,
      memorySize: 19456,
      iterations: 2,
      parallelism: 1,
      salt: sampleSalt,
      hash: sampleHash
    });

    const invalidCases = [
      "",
      "not-a-hash",
      "$pbkdf2$100000$0123456789abcdef$0123456789abcdef",
      "0123456789abcdef:fedcba9876543210",
      // Missing pepper version prefix
      valid.slice("p1:".length),
      // Zero or leading-zero pepper version
      `p0:${valid.slice("p1:".length)}`,
      `p01:${valid.slice("p1:".length)}`,
      // Wrong algorithm or version
      valid.replace("$argon2id$", "$argon2i$"),
      valid.replace("$argon2id$", "$argon2d$"),
      valid.replace("$v=19$", "$v=18$"),
      // Parameters exceeding safe verification bounds (DoS guard)
      valid.replace("m=19456", "m=131072"),
      valid.replace("t=2", "t=99"),
      valid.replace("p=1", "p=8"),
      valid.replace("m=19456", "m=4"),
      // Padded base64 is forbidden by PHC spec
      `${valid}=`,
      // Too-short salt or hash
      `p1:$argon2id$v=19$m=19456,t=2,p=1$${encodePhcBase64(new Uint8Array(4))}$${encodePhcBase64(sampleHash)}`,
      `p1:$argon2id$v=19$m=19456,t=2,p=1$${encodePhcBase64(sampleSalt)}$${encodePhcBase64(new Uint8Array(8))}`
    ];

    for (const value of invalidCases) {
      expect(parseStoredHash(value), `should reject: ${value}`).toBeNull();
    }
  });

  it("rejects non-canonical base64 trailing bits", () => {
    // 1 byte (0x00) encodes canonically to "AA"; "AB" has non-zero trailing padding bits.
    expect(decodePhcBase64("AA")).toEqual(new Uint8Array([0]));
    expect(decodePhcBase64("AB")).toBeNull();
  });
});
