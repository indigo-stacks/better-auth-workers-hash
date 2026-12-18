import {getArgon2WasmMemoryBytes} from "@indigo-stacks/better-auth-workers-hash/worker";
import {
  hashWithConfig,
  verifyWithConfig,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";
import {
  OWASP_PROFILES,
  type OwaspProfileName
} from "@indigo-stacks/better-auth-workers-hash/worker";

export interface LoadTestEnv {
  LOADTEST_TOKEN?: string;
  LOADTEST_PEPPER_V1?: string;
}

let isolateId: string | null = null;
const textEncoder = new TextEncoder();

function getIsolateId(): string {
  if (isolateId === null) {
    isolateId = crypto.randomUUID();
  }
  return isolateId;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {"content-type": "application/json; charset=utf-8"}
  });
}

async function isAuthorized(
  request: Request,
  expectedToken: string | undefined
): Promise<{ok: boolean; status?: number; error?: string}> {
  if (typeof expectedToken !== "string" || expectedToken.trim().length < 16) {
    return {
      ok: false,
      status: 503,
      error: "LOADTEST_TOKEN secret is not configured (minimum 16 characters)"
    };
  }

  const header = request.headers.get("authorization");
  if (!header || !header.startsWith("Bearer ")) {
    return {ok: false, status: 401, error: "Unauthorized"};
  }

  const presented = header.slice("Bearer ".length);
  const [presentedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(presented)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expectedToken))
  ]);

  if (!crypto.subtle.timingSafeEqual(presentedDigest, expectedDigest)) {
    return {ok: false, status: 401, error: "Unauthorized"};
  }

  return {ok: true};
}

function getLoadTestConfig(env: LoadTestEnv): AppHasherConfig {
  return {
    app: "loadtest",
    activePepperVersion: 1,
    peppers: {
      1: env.LOADTEST_PEPPER_V1
    }
  };
}

function isOwaspProfileName(value: unknown): value is OwaspProfileName {
  return typeof value === "string" && value in OWASP_PROFILES;
}

/**
 * Temporary HTTP Worker used ONLY for Steps 2-4 of the Workers Paid memory and
 * load test. Delete this deployment after recording results; production apps
 * must call the RPC-only password-hasher Worker over service bindings.
 */
export default {
  async fetch(request: Request, env: LoadTestEnv): Promise<Response> {
    const auth = await isAuthorized(request, env.LOADTEST_TOKEN);
    if (!auth.ok) {
      return jsonResponse({error: auth.error}, auth.status ?? 401);
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({
        ok: true,
        isolateId: getIsolateId(),
        wasmMemoryBytes: getArgon2WasmMemoryBytes()
      });
    }

    if (request.method === "POST" && url.pathname === "/fixture") {
      let body: {profile?: unknown; password?: unknown};
      try {
        body = (await request.json()) as {
          profile?: unknown;
          password?: unknown;
        };
      } catch {
        return jsonResponse({error: "Invalid JSON body"}, 400);
      }

      const profileName = body.profile ?? "19mib";
      if (!isOwaspProfileName(profileName)) {
        return jsonResponse(
          {
            error: `Unsupported profile "${String(profileName)}". Use one of: ${Object.keys(OWASP_PROFILES).join(", ")}`
          },
          400
        );
      }

      const password =
        typeof body.password === "string" && body.password.length > 0
          ? body.password
          : "load-test-fixture-password";
      const profile = OWASP_PROFILES[profileName];

      const start = performance.now();
      const hash = hashWithConfig(getLoadTestConfig(env), password, profile);
      const serverWallMs = performance.now() - start;

      return jsonResponse({
        profile: profileName,
        params: {
          memorySize: profile.memorySize,
          iterations: profile.iterations,
          parallelism: profile.parallelism
        },
        hash,
        isolateId: getIsolateId(),
        wasmMemoryBytes: getArgon2WasmMemoryBytes(),
        serverWallMs: Number(serverWallMs.toFixed(2))
      });
    }

    if (request.method === "POST" && url.pathname === "/verify") {
      let body: {password?: unknown; hash?: unknown};
      try {
        body = (await request.json()) as {password?: unknown; hash?: unknown};
      } catch {
        return jsonResponse({error: "Invalid JSON body"}, 400);
      }

      if (typeof body.password !== "string" || typeof body.hash !== "string") {
        return jsonResponse(
          {error: "Body must include string fields: password, hash"},
          400
        );
      }

      const start = performance.now();
      const valid = verifyWithConfig(
        getLoadTestConfig(env),
        body.password,
        body.hash
      );
      const serverWallMs = performance.now() - start;

      return jsonResponse({
        ok: true,
        valid,
        isolateId: getIsolateId(),
        wasmMemoryBytes: getArgon2WasmMemoryBytes(),
        serverWallMs: Number(serverWallMs.toFixed(2))
      });
    }

    return jsonResponse({error: "Not Found"}, 404);
  }
} satisfies ExportedHandler<LoadTestEnv>;
