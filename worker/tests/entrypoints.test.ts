import {exports} from "cloudflare:workers";
import {describe, expect, it} from "vitest";
import {getArgon2WasmMemoryBytes} from "@indigo-stacks/better-auth-workers-hash/worker";

describe("Worker HTTP route and RPC entrypoints", () => {
  it("returns 404 on every HTTP route (no public route)", async () => {
    const paths = ["/", "/hash", "/verify", "/health"];
    for (const path of paths) {
      const getRes = await exports.default.fetch(
        `https://example.invalid${path}`
      );
      expect(getRes.status).toBe(404);

      const postRes = await exports.default.fetch(
        `https://example.invalid${path}`,
        {method: "POST"}
      );
      expect(postRes.status).toBe(404);
    }
  });

  it("hashes, verifies, and checks needsRehash through ExampleAppHasher RPC", async () => {
    const stored = await exports.ExampleAppHasher.hash("rpc-test-password");

    expect(stored).toMatch(/^p1:\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(
      await exports.ExampleAppHasher.verify("rpc-test-password", stored)
    ).toBe(true);
    expect(
      await exports.ExampleAppHasher.verify("wrong-password", stored)
    ).toBe(false);
    expect(await exports.ExampleAppHasher.needsRehash(stored)).toBe(false);
  });

  it("isolates peppers between separate app entrypoints", async () => {
    const exampleHash = await exports.ExampleAppHasher.hash("shared-password");
    const anotherHash = await exports.AnotherAppHasher.hash("shared-password");

    expect(
      await exports.ExampleAppHasher.verify("shared-password", exampleHash)
    ).toBe(true);
    expect(
      await exports.AnotherAppHasher.verify("shared-password", anotherHash)
    ).toBe(true);

    // Cross-app verification must fail because each entrypoint reads its own pepper secret.
    expect(
      await exports.AnotherAppHasher.verify("shared-password", exampleHash)
    ).toBe(false);
    expect(
      await exports.ExampleAppHasher.verify("shared-password", anotherHash)
    ).toBe(false);
  });

  it("handles parallel RPC verify() calls with constant Wasm memory", async () => {
    const stored = await exports.ExampleAppHasher.hash("parallel-password");
    const memBefore = getArgon2WasmMemoryBytes();

    const results = await Promise.all(
      Array.from({length: 5}, () =>
        exports.ExampleAppHasher.verify("parallel-password", stored)
      )
    );

    expect(results).toEqual([true, true, true, true, true]);
    expect(getArgon2WasmMemoryBytes()).toBe(memBefore);
  });
});
