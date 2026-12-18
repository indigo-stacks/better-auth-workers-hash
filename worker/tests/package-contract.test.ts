import {exports} from "cloudflare:workers";
import {createExecutionContext} from "cloudflare:test";
import {
  BasePasswordHasher,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";
import {describe, expect, it, vi} from "vitest";
import {
  createPasswordHasher,
  isBindingHash
} from "@indigo-stacks/better-auth-workers-hash";

// Both package paths resolve through package.json exports to built dist/ files.
class ConsumerHasher extends BasePasswordHasher<{PEPPER_V1: string}> {
  protected getConfig(): AppHasherConfig {
    return {
      app: "consumer",
      activePepperVersion: 1,
      peppers: {1: this.env.PEPPER_V1}
    };
  }
}

// Runs the published package against the real RPC entrypoint so that the
// hash format and method signatures cannot drift apart.
describe("@indigo-stacks/better-auth-workers-hash with the hasher binding", () => {
  it("extends the built ./worker export with a consumer-owned environment", async () => {
    const hasher = new ConsumerHasher(createExecutionContext(), {
      PEPPER_V1: "consumer-test-pepper-at-least-32-bytes"
    });
    const stored = await hasher.hash("consumer-password");

    expect(isBindingHash(stored)).toBe(true);
    expect(await hasher.verify("consumer-password", stored)).toBe(true);
    expect(await hasher.verify("wrong-password", stored)).toBe(false);
    expect(await hasher.needsRehash(stored)).toBe(false);
  });

  it("hashes and verifies through the RPC entrypoint", async () => {
    const hasher = createPasswordHasher({binding: exports.ExampleAppHasher});

    const stored = await hasher.hash("contract-password");

    expect(isBindingHash(stored)).toBe(true);
    await expect(
      hasher.verify({password: "contract-password", hash: stored})
    ).resolves.toBe(true);
    await expect(
      hasher.verify({password: "wrong-password", hash: stored})
    ).resolves.toBe(false);
  });

  it("migrates a PBKDF2 hash to Argon2id on login", async () => {
    const pbkdf2 = await createPasswordHasher().hash("migrate-password");
    const onRehash = vi.fn();
    const hasher = createPasswordHasher({
      binding: exports.ExampleAppHasher,
      onRehash
    });

    await expect(
      hasher.verify({password: "migrate-password", hash: pbkdf2})
    ).resolves.toBe(true);
    expect(onRehash).toHaveBeenCalledTimes(1);

    const {newHash} = onRehash.mock.calls[0]![0];
    expect(isBindingHash(newHash)).toBe(true);

    onRehash.mockClear();
    await expect(
      hasher.verify({password: "migrate-password", hash: newHash})
    ).resolves.toBe(true);
    expect(onRehash).not.toHaveBeenCalled();
  });
});
