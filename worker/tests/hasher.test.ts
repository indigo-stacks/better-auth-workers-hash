import {describe, expect, it} from "vitest";
import {
  hashWithConfig,
  needsRehashWithConfig,
  verifyWithConfig,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";
import {OWASP_PROFILES} from "@indigo-stacks/better-auth-workers-hash/worker";

const PEPPER_V1 = "pepper-v1-test-secret-at-least-32-bytes";
const PEPPER_V2 = "pepper-v2-rotated-secret-at-least-32-bytes";

const FAST_TEST_PROFILE = {
  memorySize: 64,
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
  saltLength: 16
} as const;

describe("hasher core (pepper versions, verification, rehash)", () => {
  it("hashes with the default 19 MiB/t=2/p=1 profile and verifies", () => {
    const config: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: PEPPER_V1}
    };

    const hashA = hashWithConfig(config, "correct horse battery staple");
    const hashB = hashWithConfig(config, "correct horse battery staple");

    expect(hashA).toMatch(/^p1:\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(hashA).not.toBe(hashB);

    expect(
      verifyWithConfig(config, "correct horse battery staple", hashA)
    ).toBe(true);
    expect(verifyWithConfig(config, "wrong password", hashA)).toBe(false);
    expect(verifyWithConfig(config, "", hashA)).toBe(false);
    expect(needsRehashWithConfig(config, hashA)).toBe(false);
  });

  it("handles Unicode passwords and rejects empty or oversized passwords", () => {
    const config: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: PEPPER_V1},
      profile: FAST_TEST_PROFILE
    };

    const unicodePassword = "パスワード🔑ÅÄÖ";
    const stored = hashWithConfig(config, unicodePassword);
    expect(verifyWithConfig(config, unicodePassword, stored)).toBe(true);
    expect(verifyWithConfig(config, "パスワード🔑ÅÄO", stored)).toBe(false);

    expect(() => hashWithConfig(config, "")).toThrow(/non-empty/);
    expect(() => hashWithConfig(config, "a".repeat(4097))).toThrow(/maximum/);
    expect(verifyWithConfig(config, "a".repeat(4097), stored)).toBe(false);
  });

  it("supports zero-downtime pepper rotation and rehash detection", () => {
    const v1Config: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: PEPPER_V1},
      profile: FAST_TEST_PROFILE
    };

    const oldHash = hashWithConfig(v1Config, "my-secret-passphrase");
    expect(oldHash.startsWith("p1:")).toBe(true);

    // Rotate active pepper to v2 while keeping v1 available for verification.
    const rotatedConfig: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 2,
      peppers: {1: PEPPER_V1, 2: PEPPER_V2},
      profile: FAST_TEST_PROFILE
    };

    expect(
      verifyWithConfig(rotatedConfig, "my-secret-passphrase", oldHash)
    ).toBe(true);
    expect(needsRehashWithConfig(rotatedConfig, oldHash)).toBe(true);

    const newHash = hashWithConfig(rotatedConfig, "my-secret-passphrase");
    expect(newHash.startsWith("p2:")).toBe(true);
    expect(
      verifyWithConfig(rotatedConfig, "my-secret-passphrase", newHash)
    ).toBe(true);
    expect(needsRehashWithConfig(rotatedConfig, newHash)).toBe(false);

    // Once v1 is retired, old hashes no longer verify.
    const v2OnlyConfig: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 2,
      peppers: {2: PEPPER_V2},
      profile: FAST_TEST_PROFILE
    };
    expect(
      verifyWithConfig(v2OnlyConfig, "my-secret-passphrase", oldHash)
    ).toBe(false);
    expect(needsRehashWithConfig(v2OnlyConfig, oldHash)).toBe(true);
  });

  it("flags profile changes and legacy hash formats for rehash", () => {
    const config19: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: PEPPER_V1},
      profile: OWASP_PROFILES["19mib"]
    };

    const hash12 = hashWithConfig(
      config19,
      "migrate-me",
      OWASP_PROFILES["12mib"]
    );
    expect(hash12).toMatch(/^p1:\$argon2id\$v=19\$m=12288,t=3,p=1\$/);
    expect(verifyWithConfig(config19, "migrate-me", hash12)).toBe(true);
    expect(needsRehashWithConfig(config19, hash12)).toBe(true);

    // Legacy PBKDF2 / scrypt formats
    expect(
      needsRehashWithConfig(config19, "$pbkdf2$100000$00112233$44556677")
    ).toBe(true);
    expect(needsRehashWithConfig(config19, "abcdef0123:456789abcd")).toBe(true);
    expect(
      verifyWithConfig(
        config19,
        "migrate-me",
        "$pbkdf2$100000$00112233$44556677"
      )
    ).toBe(false);
  });

  it("fails closed when a declared pepper secret is missing or too short", () => {
    const missingConfig: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: undefined},
      profile: FAST_TEST_PROFILE
    };
    expect(() => hashWithConfig(missingConfig, "password")).toThrow(
      /Missing pepper secret/
    );

    const shortConfig: AppHasherConfig = {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {1: "too-short"},
      profile: FAST_TEST_PROFILE
    };
    expect(() => hashWithConfig(shortConfig, "password")).toThrow(
      /at least 16 bytes/
    );

    // Valid hash created with pepper v1, then verified when v1 secret is missing from env.
    const validHash = hashWithConfig(
      {
        app: "example-app",
        activePepperVersion: 1,
        peppers: {1: PEPPER_V1},
        profile: FAST_TEST_PROFILE
      },
      "password"
    );
    expect(() =>
      verifyWithConfig(missingConfig, "password", validHash)
    ).toThrow(/Missing pepper secret/);
  });
});
