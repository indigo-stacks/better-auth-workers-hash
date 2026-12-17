import {describe, expect, it} from "vitest";
import loadTestWorker, {type LoadTestEnv} from "../src/loadtest-worker";

const TEST_ENV: LoadTestEnv = {
  LOADTEST_TOKEN: "test-loadtest-bearer-token-32bytes",
  LOADTEST_PEPPER_V1: "test-loadtest-pepper-secret-32bytes"
};

function authedRequest(
  path: string,
  options: RequestInit = {},
  token = TEST_ENV.LOADTEST_TOKEN
): Request {
  const headers = new Headers(options.headers);
  if (token !== undefined) {
    headers.set("authorization", `Bearer ${token}`);
  }
  return new Request(`https://loadtest.invalid${path}`, {
    ...options,
    headers
  });
}

describe("loadtest-worker HTTP harness", () => {
  it("fails closed when LOADTEST_TOKEN is unset or wrong", async () => {
    const unconfigured = await loadTestWorker.fetch(
      authedRequest("/health", {method: "GET"}),
      {}
    );
    expect(unconfigured.status).toBe(503);

    const noAuth = await loadTestWorker.fetch(
      new Request("https://loadtest.invalid/health"),
      TEST_ENV
    );
    expect(noAuth.status).toBe(401);

    const wrongAuth = await loadTestWorker.fetch(
      authedRequest("/health", {method: "GET"}, "wrong-token-value-123456"),
      TEST_ENV
    );
    expect(wrongAuth.status).toBe(401);
  });

  it("creates a 19 MiB fixture and verifies it", async () => {
    const fixtureRes = await loadTestWorker.fetch(
      authedRequest("/fixture", {
        method: "POST",
        headers: {"content-type": "application/json"},
        body: JSON.stringify({profile: "19mib", password: "harness-password"})
      }),
      TEST_ENV
    );
    expect(fixtureRes.status).toBe(200);
    const fixture = (await fixtureRes.json()) as {
      profile: string;
      hash: string;
      wasmMemoryBytes: number;
      isolateId: string;
    };
    expect(fixture.profile).toBe("19mib");
    expect(fixture.hash).toMatch(/^p1:\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(fixture.wasmMemoryBytes).toBeGreaterThanOrEqual(19456 * 1024);

    const verifyRes = await loadTestWorker.fetch(
      authedRequest("/verify", {
        method: "POST",
        headers: {"content-type": "application/json"},
        body: JSON.stringify({
          password: "harness-password",
          hash: fixture.hash
        })
      }),
      TEST_ENV
    );
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as {
      ok: boolean;
      valid: boolean;
      isolateId: string;
    };
    expect(verified.ok).toBe(true);
    expect(verified.valid).toBe(true);
    expect(verified.isolateId).toBe(fixture.isolateId);
  });

  it("rejects unknown profiles and unknown routes", async () => {
    const badProfile = await loadTestWorker.fetch(
      authedRequest("/fixture", {
        method: "POST",
        headers: {"content-type": "application/json"},
        body: JSON.stringify({profile: "999mib"})
      }),
      TEST_ENV
    );
    expect(badProfile.status).toBe(400);

    const notFound = await loadTestWorker.fetch(
      authedRequest("/unknown", {method: "GET"}),
      TEST_ENV
    );
    expect(notFound.status).toBe(404);
  });
});
