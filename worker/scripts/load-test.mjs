import fs from "node:fs";
import {performance} from "node:perf_hooks";
import {parseArgs} from "node:util";

const VALID_PROFILES = ["19mib", "46mib", "12mib"];
const DEFAULT_PASSWORD = "load-test-fixture-password";

function printHelp() {
  console.log(`Usage: node scripts/load-test.mjs [options]

Sends parallel verify() requests against the temporary load-test Worker
(src/loadtest-worker.ts) and reports Error 1102 counts, p50/p99 latency,
isolate fan-out, peak Wasm linear memory, and optional CPU times from a
wrangler tail JSON log.

Options:
  --url <url>             Base URL of load-test Worker (default: http://127.0.0.1:8788)
  --token <token>         Bearer token (or set LOADTEST_TOKEN env var)
  --profiles <list>       Comma-separated profiles (default: 19mib,46mib)
                          Supported: 19mib (m=19456,t=2), 46mib (m=47104,t=1), 12mib (m=12288,t=3)
  --concurrencies <list>  Comma-separated parallel call counts (default: 1,5,10,20)
  --rounds <n>            Rounds per concurrency level (default: 1)
  --tail-log <path>       Optional JSONL file captured from \`wrangler tail --format json\`
                          to summarize per-request CPU time (ms) and Worker limit outcomes
  --json <path>           Optional path to write the full JSON report
  --help                  Show this help message

Capturing CPU time on a deployed Workers Paid test Worker:
  1. In terminal 1:
     pnpm wrangler tail --config wrangler.loadtest.jsonc --format json > tail.jsonl
  2. In terminal 2:
     LOADTEST_TOKEN=... node scripts/load-test.mjs --url https://<your-loadtest-worker>.workers.dev
  3. Stop terminal 1 (Ctrl+C), then summarize CPU metrics from Workers Observability
     or re-run / inspect tail.jsonl with --tail-log tail.jsonl.
`);
}

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) {
    return null;
  }
  const index = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1)
  );
  return sortedValues[index];
}

function formatMs(value) {
  return value === null || value === undefined ? "n/a" : value.toFixed(1);
}

function isError1102(status, bodyText) {
  if (status >= 500) {
    if (
      /1102|exceeded resource limits|exceeded cpu|exceeded memory|memory limit/i.test(
        bodyText
      )
    ) {
      return true;
    }
    // Cloudflare Workers resource-limit responses commonly return HTTP 503.
    if (status === 503 && /worker/i.test(bodyText)) {
      return true;
    }
  }
  return false;
}

function isLocalUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    return (
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "::1"
    );
  } catch {
    return false;
  }
}

async function createFixture(baseUrl, token, profile) {
  const response = await fetch(`${baseUrl}/fixture`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({profile, password: DEFAULT_PASSWORD})
  });

  const text = await response.text();
  if (!response.ok) {
    throw new Error(
      `POST /fixture (${profile}) failed with HTTP ${response.status}: ${text.slice(0, 300)}`
    );
  }
  return JSON.parse(text);
}

async function runSingleVerify(baseUrl, token, hash) {
  const start = performance.now();
  try {
    const response = await fetch(`${baseUrl}/verify`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({password: DEFAULT_PASSWORD, hash})
    });
    const latencyMs = performance.now() - start;
    const text = await response.text();

    if (!response.ok) {
      return {
        ok: false,
        valid: false,
        status: response.status,
        error1102: isError1102(response.status, text),
        errorDetail: `HTTP ${response.status}: ${text.slice(0, 160)}`,
        latencyMs,
        isolateId: null,
        wasmMemoryBytes: 0,
        serverWallMs: null
      };
    }

    const payload = JSON.parse(text);
    const valid = payload.valid === true;
    return {
      ok: valid,
      valid,
      status: response.status,
      error1102: false,
      errorDetail: valid ? null : "verify() returned false",
      latencyMs,
      isolateId: payload.isolateId ?? null,
      wasmMemoryBytes: Number(payload.wasmMemoryBytes ?? 0),
      serverWallMs:
        typeof payload.serverWallMs === "number" ? payload.serverWallMs : null
    };
  } catch (err) {
    return {
      ok: false,
      valid: false,
      status: 0,
      error1102: false,
      errorDetail: err instanceof Error ? err.message : String(err),
      latencyMs: performance.now() - start,
      isolateId: null,
      wasmMemoryBytes: 0,
      serverWallMs: null
    };
  }
}

function parseTailLog(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const cpuTimesMs = [];
  const outcomes = {};

  for (const line of lines) {
    let record;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }

    const url = record?.event?.request?.url;
    if (typeof url === "string" && !url.endsWith("/verify")) {
      continue;
    }

    const outcome = record?.outcome ?? "unknown";
    outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;

    const cpu =
      typeof record?.cpuTime === "number"
        ? record.cpuTime
        : typeof record?.diagnosticsChannelEvents?.[0]?.cpuTime === "number"
          ? record.diagnosticsChannelEvents[0].cpuTime
          : null;
    if (cpu !== null) {
      cpuTimesMs.push(cpu);
    }
  }

  cpuTimesMs.sort((a, b) => a - b);
  return {
    samples: cpuTimesMs.length,
    p50Ms: percentile(cpuTimesMs, 50),
    p99Ms: percentile(cpuTimesMs, 99),
    maxMs: cpuTimesMs.length > 0 ? cpuTimesMs[cpuTimesMs.length - 1] : null,
    outcomes
  };
}

function evaluateDecision(rows, tailSummary, localRun) {
  if (localRun) {
    return "Local wrangler dev run only — does NOT enforce Workers 128 MB memory or Paid CPU limits. Deploy the temporary load-test Worker on Workers Paid and re-run to decide.";
  }

  const findRow = (profile, concurrency) =>
    rows.find((r) => r.profile === profile && r.concurrency === concurrency);

  const row19 = findRow("19mib", 20);
  const row46 = findRow("46mib", 20);
  const cpuP99 = tailSummary?.p99Ms ?? null;

  if (!row19) {
    return "Run with --profiles 19mib,46mib and --concurrencies 1,5,10,20 to apply the decision rule.";
  }

  if (row19.error1102 > 0) {
    return `Error 1102 seen at 19 MiB / 20 parallel (${row19.error1102} errors). Try 12 MiB/t=3 (--profiles 12mib), another library, or move the RPC hasher to a Cloudflare Container.`;
  }

  const cpuNote =
    cpuP99 === null
      ? "Check per-request CPU time in Workers Observability / wrangler tail (target: below ~150 ms)."
      : cpuP99 <= 150
        ? `CPU p99 is ${cpuP99.toFixed(1)} ms (below 150 ms target) — continue on Workers Paid.`
        : `CPU p99 is ${cpuP99.toFixed(1)} ms (above 150 ms target) — review profile or consider a Cloudflare Container.`;

  if (row46 && row46.error1102 > 0) {
    return `No Error 1102 at 19 MiB / 20 parallel, but ${row46.error1102} Error 1102 at 46 MiB — use 19 MiB/t=2. ${cpuNote}`;
  }

  return `No Error 1102 at 20 parallel for tested profiles (19 MiB${row46 ? " and 46 MiB" : ""}). Recommended default remains 19 MiB/t=2/p=1. ${cpuNote}`;
}

async function main() {
  const {values} = parseArgs({
    options: {
      url: {type: "string", default: "http://127.0.0.1:8788"},
      token: {type: "string"},
      profiles: {type: "string", default: "19mib,46mib"},
      concurrencies: {type: "string", default: "1,5,10,20"},
      rounds: {type: "string", default: "1"},
      "tail-log": {type: "string"},
      json: {type: "string"},
      help: {type: "boolean", default: false}
    }
  });

  if (values.help) {
    printHelp();
    return;
  }

  const baseUrl = values.url.replace(/\/+$/, "");
  const token = values.token ?? process.env.LOADTEST_TOKEN;
  if (!token) {
    console.error(
      "Missing bearer token. Pass --token <token> or set LOADTEST_TOKEN."
    );
    process.exit(1);
  }

  const profiles = values.profiles
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  for (const profile of profiles) {
    if (!VALID_PROFILES.includes(profile)) {
      console.error(
        `Invalid profile "${profile}". Supported: ${VALID_PROFILES.join(", ")}`
      );
      process.exit(1);
    }
  }

  const concurrencies = values.concurrencies
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0);
  if (concurrencies.length === 0) {
    console.error("No valid concurrency values provided.");
    process.exit(1);
  }

  const rounds = Number(values.rounds);
  if (!Number.isInteger(rounds) || rounds < 1) {
    console.error("--rounds must be a positive integer.");
    process.exit(1);
  }

  const localRun = isLocalUrl(baseUrl);
  if (localRun) {
    console.log(
      "NOTE: Running against a local URL. Local wrangler dev does NOT enforce Cloudflare Workers 128 MB isolate memory or Paid CPU limits.\n"
    );
  }

  const rows = [];
  const rawRuns = [];

  for (const profile of profiles) {
    const fixture = await createFixture(baseUrl, token, profile);
    console.log(
      `Fixture ready for ${profile} (m=${fixture.params.memorySize}, t=${fixture.params.iterations}, p=${fixture.params.parallelism})`
    );

    for (const concurrency of concurrencies) {
      const results = [];
      for (let round = 0; round < rounds; round++) {
        const batch = await Promise.all(
          Array.from({length: concurrency}, () =>
            runSingleVerify(baseUrl, token, fixture.hash)
          )
        );
        results.push(...batch);
      }

      const latencies = results.map((r) => r.latencyMs).sort((a, b) => a - b);
      const serverWalls = results
        .map((r) => r.serverWallMs)
        .filter((v) => v !== null)
        .sort((a, b) => a - b);
      const isolates = new Set(
        results.map((r) => r.isolateId).filter((id) => id !== null)
      );
      const peakWasmBytes = results.reduce(
        (max, r) => Math.max(max, r.wasmMemoryBytes),
        0
      );

      const okCount = results.filter((r) => r.ok).length;
      const error1102 = results.filter((r) => r.error1102).length;
      const otherErrors = results.length - okCount - error1102;

      const row = {
        profile,
        concurrency,
        rounds,
        total: results.length,
        ok: okCount,
        error1102,
        otherErrors,
        p50Ms: percentile(latencies, 50),
        p99Ms: percentile(latencies, 99),
        maxMs: latencies[latencies.length - 1] ?? null,
        serverWallP50Ms: percentile(serverWalls, 50),
        isolates: isolates.size,
        peakWasmMiB: Number((peakWasmBytes / (1024 * 1024)).toFixed(2))
      };
      rows.push(row);
      rawRuns.push({row, results});
    }
  }

  console.log("\n### Verify Load Test Results\n");
  console.log(
    "| Profile | Parallel | OK / Total | Error 1102 | Other Err | p50 (ms) | p99 (ms) | Max (ms) | Isolates | Peak Wasm (MiB) |"
  );
  console.log(
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
  );
  for (const r of rows) {
    console.log(
      `| ${r.profile} | ${r.concurrency} | ${r.ok}/${r.total} | ${r.error1102} | ${r.otherErrors} | ${formatMs(r.p50Ms)} | ${formatMs(r.p99Ms)} | ${formatMs(r.maxMs)} | ${r.isolates} | ${r.peakWasmMiB.toFixed(2)} |`
    );
  }

  let tailSummary = null;
  if (values["tail-log"]) {
    tailSummary = parseTailLog(values["tail-log"]);
    console.log("\n### CPU Time from wrangler tail JSON log\n");
    console.log(
      `Samples: ${tailSummary.samples}, CPU p50: ${formatMs(tailSummary.p50Ms)} ms, CPU p99: ${formatMs(tailSummary.p99Ms)} ms, CPU max: ${formatMs(tailSummary.maxMs)} ms`
    );
    console.log(`Outcomes: ${JSON.stringify(tailSummary.outcomes)}`);
  } else {
    console.log(
      "\nCPU time per request: record with `wrangler tail --config wrangler.loadtest.jsonc --format json > tail.jsonl` or read Workers Observability / Analytics after a deployed Workers Paid run."
    );
  }

  const decision = evaluateDecision(rows, tailSummary, localRun);
  console.log(`\nDecision: ${decision}`);

  if (values.json) {
    const report = {
      timestamp: new Date().toISOString(),
      targetUrl: baseUrl,
      localRun,
      rows,
      tailSummary,
      decision,
      rawRuns
    };
    fs.writeFileSync(values.json, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`\nWrote JSON report to ${values.json}`);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
