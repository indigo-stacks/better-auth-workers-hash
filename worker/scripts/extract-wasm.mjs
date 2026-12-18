import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const rootDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);
const hashWasmPath = path.join(
  rootDir,
  "node_modules",
  "hash-wasm",
  "dist",
  "index.esm.js"
);
const hashWasmPkgPath = path.join(
  rootDir,
  "node_modules",
  "hash-wasm",
  "package.json"
);
const outDir = path.resolve(
  rootDir,
  "../packages/better-auth-workers-hash/src/worker/wasm"
);

const MODULES = ["argon2", "blake2b"];

function extractModuleBytes(source, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(
    `var name\\$\\w+ = "${escaped}";\\s*var data\\$\\w+ = "([^"]+)";`
  );
  const match = source.match(pattern);
  if (!match) {
    throw new Error(
      `Could not find embedded Wasm binary for "${name}" in ${hashWasmPath}`
    );
  }
  return Buffer.from(match[1], "base64");
}

function sha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

const checkOnly = process.argv.includes("--check");
const source = fs.readFileSync(hashWasmPath, "utf8");
const pkg = JSON.parse(fs.readFileSync(hashWasmPkgPath, "utf8"));

fs.mkdirSync(outDir, {recursive: true});

let mismatch = false;
for (const name of MODULES) {
  const expected = extractModuleBytes(source, name);
  const outPath = path.join(outDir, `${name}.wasm`);

  if (checkOnly) {
    if (!fs.existsSync(outPath)) {
      console.error(`Missing ${path.relative(rootDir, outPath)}`);
      mismatch = true;
      continue;
    }
    const actual = fs.readFileSync(outPath);
    if (!actual.equals(expected)) {
      console.error(
        `Mismatch for ${path.relative(rootDir, outPath)}: expected sha256=${sha256(expected)}, got sha256=${sha256(actual)}`
      );
      mismatch = true;
      continue;
    }
    console.log(
      `OK ${path.relative(rootDir, outPath)} (${expected.length} bytes, sha256=${sha256(expected)}, hash-wasm@${pkg.version})`
    );
  } else {
    fs.writeFileSync(outPath, expected);
    console.log(
      `Wrote ${path.relative(rootDir, outPath)} (${expected.length} bytes, sha256=${sha256(expected)}, hash-wasm@${pkg.version})`
    );
  }
}

if (mismatch) {
  process.exit(1);
}
