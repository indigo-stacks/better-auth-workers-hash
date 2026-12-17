import {exports} from "cloudflare:workers";
import {describe, expect, it, vi} from "vitest";
import {
  createPasswordHasher,
  isBindingHash
} from "@indigo-stacks/better-auth-workers-hash";

// Runs the published package against the real RPC entrypoint so that the
// hash format and method signatures cannot drift apart.
describe("@indigo-stacks/better-auth-workers-hash with the hasher binding", () => {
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
