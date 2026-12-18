// Worker-only entrypoint. Keep this module out of the client entrypoint.
export {
  BasePasswordHasher,
  MIN_PEPPER_BYTES,
  hashWithConfig,
  verifyWithConfig,
  needsRehashWithConfig,
  type AppHasherConfig,
  type PasswordHasherRpc
} from "./hasher.js";
export * from "./phc.js";
export {
  computeArgon2idRaw,
  getArgon2WasmMemoryBytes,
  type Argon2idRawOptions
} from "./argon2-wasm.js";
