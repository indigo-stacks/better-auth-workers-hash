import {cp, mkdir} from "node:fs/promises";

// tsc preserves the static *.wasm imports but does not copy their targets.
const source = new URL("../src/worker/wasm/", import.meta.url);
const destination = new URL("../dist/worker/wasm/", import.meta.url);
await mkdir(destination, {recursive: true});
await cp(source, destination, {recursive: true});
