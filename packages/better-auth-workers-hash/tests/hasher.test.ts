import {describe, expect, it, vi} from "vitest";
import {hashPassword as hashLegacyScrypt} from "better-auth/crypto";
import {
  PBKDF2_SHA256_PREFIX,
  PBKDF2_SHA512_ITERATIONS,
  PBKDF2_SHA512_PREFIX,
  WORKERS_PBKDF2_MAX_ITERATIONS,
  constantTimeEqual,
  createPasswordHasher,
  isBindingHash,
  needsRehash,
  type PasswordHasherBinding
} from "../src/index.js";

const BINDING_PREFIX = "p1:$argon2id$";

function mockBinding(
  options: {needsRehash?: (storedHash: string) => boolean} = {}
): PasswordHasherBinding {
  return {
    hash: vi.fn(
      async (password: string) => `${BINDING_PREFIX}v=19$mock$${password}`
    ),
    verify: vi.fn(
      async (password: string, storedHash: string) =>
        storedHash === `${BINDING_PREFIX}v=19$mock$${password}`
    ),
    needsRehash: vi.fn(async (storedHash: string) =>
      options.needsRehash ? options.needsRehash(storedHash) : false
    )
  };
}

function bufferToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function derivePbkdf2Format(
  password: string,
  iterations: number,
  algorithm: "SHA-256" | "SHA-512"
): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: salt.buffer,
      iterations,
      hash: algorithm
    },
    keyMaterial,
    256
  );

  const prefix =
    algorithm === "SHA-512" ? PBKDF2_SHA512_PREFIX : PBKDF2_SHA256_PREFIX;
  return `${prefix}${iterations}$${bufferToHex(salt.buffer)}$${bufferToHex(hash)}`;
}

describe("@indigo-stacks/better-auth-workers-hash", () => {
  describe("Workers PBKDF2 iteration cap guards", () => {
    it("keeps every exported PBKDF2 iteration constant at or below 100,000", () => {
      // Deployed Workers reject PBKDF2 above 100,000 iterations with
      // NotSupportedError, while local runtimes do not enforce the limit.
      expect(WORKERS_PBKDF2_MAX_ITERATIONS).toBe(100_000);
      expect(PBKDF2_SHA512_ITERATIONS).toBeLessThanOrEqual(100_000);
      expect(PBKDF2_SHA512_ITERATIONS).toBeGreaterThan(0);
    });

    it("produces a default hash whose iteration count stays within 100,000", async () => {
      const hasher = createPasswordHasher();
      const hash = await hasher.hash("correct horse battery staple");
      const parts = hash.split("$");
      const iterations = Number(parts[2]);

      expect(parts[1]).toBe("pbkdf2-sha512");
      expect(iterations).toBe(PBKDF2_SHA512_ITERATIONS);
      expect(iterations).toBeLessThanOrEqual(100_000);
    });

    it.each([
      0,
      -1,
      100_001,
      600_000,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY
    ])(
      "rejects invalid iterations option %s with a RangeError",
      (iterations) => {
        expect(() => createPasswordHasher({iterations})).toThrow(RangeError);
      }
    );
  });

  describe("format round trips", () => {
    it("hashes and verifies PBKDF2-HMAC-SHA512 at the default iteration count", async () => {
      const hasher = createPasswordHasher();
      const hash = await hasher.hash("correct horse battery staple");

      expect(hash).toMatch(
        new RegExp(
          `^\\$pbkdf2-sha512\\$${PBKDF2_SHA512_ITERATIONS}\\$[0-9a-f]{32}\\$[0-9a-f]{64}$`
        )
      );
      await expect(
        hasher.verify({password: "correct horse battery staple", hash})
      ).resolves.toBe(true);
      await expect(
        hasher.verify({password: "wrong password", hash})
      ).resolves.toBe(false);
    });

    it("uses a distinct salt for each hash and supports Unicode passwords", async () => {
      const hasher = createPasswordHasher();
      const password = "pässwörd-🔐-パスワード";
      const first = await hasher.hash(password);
      const second = await hasher.hash(password);

      expect(first).not.toBe(second);
      await expect(hasher.verify({password, hash: first})).resolves.toBe(true);
      await expect(hasher.verify({password, hash: second})).resolves.toBe(true);
    });

    it("verifies PBKDF2-HMAC-SHA512 hashes using the stored iteration count", async () => {
      const customHasher = createPasswordHasher({iterations: 1000});
      const defaultHasher = createPasswordHasher();
      const hash = await customHasher.hash("custom-count-password");

      expect(hash).toMatch(
        /^\$pbkdf2-sha512\$1000\$[0-9a-f]{32}\$[0-9a-f]{64}$/
      );
      await expect(
        defaultHasher.verify({password: "custom-count-password", hash})
      ).resolves.toBe(true);
      await expect(
        defaultHasher.verify({password: "other-password", hash})
      ).resolves.toBe(false);
    });

    it("verifies legacy PBKDF2-HMAC-SHA256 ($pbkdf2$) hashes at any valid count", async () => {
      const hasher = createPasswordHasher();
      const legacyLow = await derivePbkdf2Format(
        "legacy sha256 password",
        1000,
        "SHA-256"
      );
      const legacyMax = await derivePbkdf2Format(
        "legacy sha256 max",
        100_000,
        "SHA-256"
      );

      await expect(
        hasher.verify({password: "legacy sha256 password", hash: legacyLow})
      ).resolves.toBe(true);
      await expect(
        hasher.verify({password: "wrong password", hash: legacyLow})
      ).resolves.toBe(false);
      await expect(
        hasher.verify({password: "legacy sha256 max", hash: legacyMax})
      ).resolves.toBe(true);
    });

    it("verifies legacy Better Auth scrypt (<saltHex>:<keyHex>) hashes", async () => {
      const hasher = createPasswordHasher();
      const legacyHash = await hashLegacyScrypt("legacy scrypt password");

      expect(legacyHash).toMatch(/^[0-9a-f]+:[0-9a-f]+$/i);
      await expect(
        hasher.verify({password: "legacy scrypt password", hash: legacyHash})
      ).resolves.toBe(true);
      await expect(
        hasher.verify({password: "wrong password", hash: legacyHash})
      ).resolves.toBe(false);
    });

    it("delegates hashing and Argon2id verification to a configured binding", async () => {
      const binding = mockBinding();

      const hasher = createPasswordHasher({binding});
      const stored = await hasher.hash("argon-secret");

      expect(stored).toBe(`${BINDING_PREFIX}v=19$mock$argon-secret`);
      expect(binding.hash).toHaveBeenCalledWith("argon-secret");

      await expect(
        hasher.verify({password: "argon-secret", hash: stored})
      ).resolves.toBe(true);
      await expect(
        hasher.verify({password: "wrong-secret", hash: stored})
      ).resolves.toBe(false);
      expect(binding.verify).toHaveBeenCalledTimes(2);
      expect(binding.verify).toHaveBeenCalledWith("argon-secret", stored);
    });

    it("recognizes only pepper-versioned Argon2id hashes as binding hashes", () => {
      expect(isBindingHash("p1:$argon2id$v=19$m=19456,t=2,p=1$s$h")).toBe(true);
      expect(isBindingHash("p12:$argon2id$v=19$m=19456,t=2,p=1$s$h")).toBe(
        true
      );
      expect(isBindingHash("$argon2id$v=19$m=19456,t=2,p=1$s$h")).toBe(false);
      expect(isBindingHash("p0:$argon2id$v=19$m=19456,t=2,p=1$s$h")).toBe(
        false
      );
      expect(isBindingHash("p1:$pbkdf2-sha512$100000$s$h")).toBe(false);
    });
  });

  describe("malformed hashes", () => {
    const validSalt = "0".repeat(32);
    const validHash = "a".repeat(64);

    it.each([
      "",
      "not-a-password-hash",
      "$pbkdf2$abc$xx$yy",
      "$pbkdf2-sha512$abc$xx$yy",
      `$pbkdf2$0$${validSalt}$${validHash}`,
      `$pbkdf2$-100$${validSalt}$${validHash}`,
      `$pbkdf2$100001$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$0$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$-1$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$1e5$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$01000$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$100001$${validSalt}$${validHash}`,
      `$pbkdf2-sha512$100000$not-hex$${validHash}`,
      `$pbkdf2-sha512$100000$${validSalt}$short`,
      `$pbkdf2-sha512$100000$${validSalt}$${validHash}$extra`,
      `$pbkdf2$100000$not-hex$${validHash}`,
      `$pbkdf2$100000$${validSalt}$short`,
      "$argon2id$v=19$m=19456,t=2,p=1$salt$hash",
      "p1:$argon2id$v=19$m=19456,t=2,p=1$salt$hash",
      "deadbeef:deadbeef"
    ])("returns false without throwing for malformed hash %s", async (hash) => {
      const hasher = createPasswordHasher();
      await expect(hasher.verify({password: "password", hash})).resolves.toBe(
        false
      );
    });

    it("returns false without throwing when binding.verify throws", async () => {
      const binding: PasswordHasherBinding = {
        ...mockBinding(),
        verify: vi.fn(async () => {
          throw new Error("corrupted argon2id payload");
        })
      };
      const hasher = createPasswordHasher({binding});

      await expect(
        hasher.verify({
          password: "password",
          hash: `${BINDING_PREFIX}corrupted`
        })
      ).resolves.toBe(false);
    });
  });

  describe("constant-time comparison", () => {
    it("uses crypto.subtle.timingSafeEqual on Workers", () => {
      const subtle = crypto.subtle as SubtleCrypto & {
        timingSafeEqual?: (
          a: ArrayBuffer | ArrayBufferView,
          b: ArrayBuffer | ArrayBufferView
        ) => boolean;
      };
      expect(typeof subtle.timingSafeEqual).toBe("function");

      const spy = vi.spyOn(subtle, "timingSafeEqual");
      const a = new Uint8Array([1, 2, 3, 4]);
      const b = new Uint8Array([1, 2, 3, 4]);
      const c = new Uint8Array([1, 2, 3, 5]);
      const shorter = new Uint8Array([1, 2, 3]);

      expect(constantTimeEqual(a, b)).toBe(true);
      expect(constantTimeEqual(a, c)).toBe(false);
      // Mismatched lengths short-circuit before calling timingSafeEqual, which
      // would otherwise throw a TypeError on Workers.
      expect(constantTimeEqual(a, shorter)).toBe(false);
      expect(spy).toHaveBeenCalledTimes(2);

      spy.mockRestore();
    });

    it("falls back cleanly when crypto.subtle.timingSafeEqual is unavailable", () => {
      const subtle = crypto.subtle as SubtleCrypto & {
        timingSafeEqual?: (
          a: ArrayBuffer | ArrayBufferView,
          b: ArrayBuffer | ArrayBufferView
        ) => boolean;
      };
      const descriptor = Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(subtle),
        "timingSafeEqual"
      );
      const original = subtle.timingSafeEqual;

      Object.defineProperty(subtle, "timingSafeEqual", {
        value: undefined,
        configurable: true,
        writable: true
      });

      try {
        expect(
          constantTimeEqual(
            new Uint8Array([10, 20, 30]),
            new Uint8Array([10, 20, 30])
          )
        ).toBe(true);
        expect(
          constantTimeEqual(
            new Uint8Array([10, 20, 30]),
            new Uint8Array([10, 20, 31])
          )
        ).toBe(false);
        expect(
          constantTimeEqual(
            new Uint8Array([10, 20]),
            new Uint8Array([10, 20, 30])
          )
        ).toBe(false);
      } finally {
        if (descriptor) {
          Reflect.deleteProperty(subtle, "timingSafeEqual");
        } else {
          subtle.timingSafeEqual = original;
        }
      }
    });
  });

  describe("rehash on login", () => {
    it("does not rehash a current PBKDF2-SHA512 hash at the configured iteration count", async () => {
      const onRehash = vi.fn();
      const hasher = createPasswordHasher({onRehash});
      const currentHash = await hasher.hash("up-to-date");

      await expect(needsRehash(currentHash)).resolves.toBe(false);
      await expect(
        hasher.verify({password: "up-to-date", hash: currentHash})
      ).resolves.toBe(true);
      expect(onRehash).not.toHaveBeenCalled();
    });

    it("rehashes a PBKDF2-SHA512 hash with an outdated iteration count", async () => {
      const onRehash = vi.fn();
      const oldHash = await derivePbkdf2Format("upgrade-me", 1000, "SHA-512");
      const hasher = createPasswordHasher({onRehash});

      await expect(needsRehash(oldHash)).resolves.toBe(true);
      await expect(
        hasher.verify({password: "upgrade-me", hash: oldHash})
      ).resolves.toBe(true);
      expect(onRehash).toHaveBeenCalledTimes(1);

      const [{oldHash: reportedOld, newHash}] = onRehash.mock.calls[0]!;
      expect(reportedOld).toBe(oldHash);
      expect(newHash).toMatch(
        new RegExp(
          `^\\$pbkdf2-sha512\\$${PBKDF2_SHA512_ITERATIONS}\\$[0-9a-f]{32}\\$[0-9a-f]{64}$`
        )
      );
      await expect(
        hasher.verify({password: "upgrade-me", hash: newHash})
      ).resolves.toBe(true);
    });

    it("rehashes a legacy PBKDF2-SHA256 hash on successful verification", async () => {
      const onRehash = vi.fn();
      const oldHash = await derivePbkdf2Format("sha256-user", 1000, "SHA-256");
      const hasher = createPasswordHasher({onRehash});

      await expect(needsRehash(oldHash)).resolves.toBe(true);
      await expect(
        hasher.verify({password: "sha256-user", hash: oldHash})
      ).resolves.toBe(true);
      expect(onRehash).toHaveBeenCalledTimes(1);
      expect(
        onRehash.mock.calls[0]![0].newHash.startsWith(PBKDF2_SHA512_PREFIX)
      ).toBe(true);
    });

    it("rehashes a legacy Better Auth scrypt hash on successful verification", async () => {
      const onRehash = vi.fn();
      const oldHash = await hashLegacyScrypt("scrypt-user");
      const hasher = createPasswordHasher({onRehash});

      await expect(needsRehash(oldHash)).resolves.toBe(true);
      await expect(
        hasher.verify({password: "scrypt-user", hash: oldHash})
      ).resolves.toBe(true);
      expect(onRehash).toHaveBeenCalledTimes(1);
      expect(
        onRehash.mock.calls[0]![0].newHash.startsWith(PBKDF2_SHA512_PREFIX)
      ).toBe(true);
    });

    it("rehashes a PBKDF2 hash to Argon2id when a binding is configured", async () => {
      const binding = mockBinding();
      const onRehash = vi.fn();
      const oldHash = await derivePbkdf2Format(
        "migrate-argon",
        1000,
        "SHA-512"
      );
      const hasher = createPasswordHasher({binding, onRehash});

      await expect(needsRehash(oldHash, {binding})).resolves.toBe(true);
      await expect(
        hasher.verify({password: "migrate-argon", hash: oldHash})
      ).resolves.toBe(true);
      expect(onRehash).toHaveBeenCalledWith({
        oldHash,
        newHash: `${BINDING_PREFIX}v=19$mock$migrate-argon`
      });

      onRehash.mockClear();
      const argonHash = `${BINDING_PREFIX}v=19$mock$migrate-argon`;
      await expect(needsRehash(argonHash, {binding})).resolves.toBe(false);
      await expect(
        hasher.verify({password: "migrate-argon", hash: argonHash})
      ).resolves.toBe(true);
      expect(onRehash).not.toHaveBeenCalled();
    });

    it("rehashes an Argon2id hash when the binding reports a retired pepper", async () => {
      const retired = `${BINDING_PREFIX}v=19$mock$rotate-me`;
      const binding = mockBinding({
        needsRehash: (storedHash) => storedHash === retired
      });
      const onRehash = vi.fn();
      const hasher = createPasswordHasher({binding, onRehash});

      await expect(
        hasher.verify({password: "rotate-me", hash: retired})
      ).resolves.toBe(true);
      expect(binding.needsRehash).toHaveBeenCalledWith(retired);
      expect(onRehash).toHaveBeenCalledTimes(1);
      expect(binding.hash).toHaveBeenCalledWith("rotate-me");
    });

    it("keeps a valid login when binding.needsRehash throws", async () => {
      const binding: PasswordHasherBinding = {
        ...mockBinding(),
        needsRehash: vi.fn(async () => {
          throw new Error("hasher unavailable");
        })
      };
      const onRehash = vi.fn();
      const onRehashError = vi.fn();
      const stored = `${BINDING_PREFIX}v=19$mock$still-valid`;
      const hasher = createPasswordHasher({binding, onRehash, onRehashError});

      await expect(
        hasher.verify({password: "still-valid", hash: stored})
      ).resolves.toBe(true);
      expect(onRehash).not.toHaveBeenCalled();
      expect(onRehashError).toHaveBeenCalledTimes(1);
    });

    it("never calls onRehash when verification fails", async () => {
      const onRehash = vi.fn();
      const oldHash = await derivePbkdf2Format(
        "real-password",
        1000,
        "SHA-256"
      );
      const hasher = createPasswordHasher({onRehash});

      await expect(
        hasher.verify({password: "wrong-password", hash: oldHash})
      ).resolves.toBe(false);
      expect(onRehash).not.toHaveBeenCalled();
    });

    it("still returns true and notifies onRehashError if onRehash throws", async () => {
      const failure = new Error("D1 write failed");
      const onRehashError = vi.fn();
      const oldHash = await derivePbkdf2Format("still-valid", 1000, "SHA-256");
      const hasher = createPasswordHasher({
        onRehash: async () => {
          throw failure;
        },
        onRehashError
      });

      await expect(
        hasher.verify({password: "still-valid", hash: oldHash})
      ).resolves.toBe(true);
      expect(onRehashError).toHaveBeenCalledWith(failure, oldHash);
    });
  });
});
