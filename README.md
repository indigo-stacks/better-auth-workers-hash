# better-auth-workers-hash

Password hashing for [Better Auth](https://www.better-auth.com/) apps on Cloudflare Workers.

This repository has two parts that share one hash format and one RPC contract:

| Part                                                                           | Path                                | What it is                                                                                                                                                               |
| ------------------------------------------------------------------------------ | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`@indigo-stacks/better-auth-workers-hash`](packages/better-auth-workers-hash) | `packages/better-auth-workers-hash` | npm package. Plugs into Better Auth's `emailAndPassword.password`. Hashes with Web Crypto PBKDF2-HMAC-SHA512 by default, verifies legacy formats, and rehashes on login. |
| [Hasher Worker](worker)                                                        | `worker`                            | Optional Cloudflare Worker. Runs Argon2id with a per-app pepper and is called over a service binding. Deploy it once per Cloudflare account.                             |

Apps install only the package. To move an app to Argon2id, deploy the hasher Worker, add a service binding to it, and pass that binding to `createPasswordHasher({binding})`. Existing hashes keep working and move to Argon2id when users sign in.

## Hash formats

| Format                                                      | Produced by                            |
| ----------------------------------------------------------- | -------------------------------------- |
| `$pbkdf2-sha512$<iterations>$<saltHex>$<hashHex>`           | The package (default)                  |
| `p<pepperVersion>:$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>` | The hasher Worker                      |
| `$pbkdf2$<iterations>$<saltHex>$<hashHex>`                  | Legacy, verify only                    |
| `<saltHex>:<keyHex>`                                        | Legacy Better Auth scrypt, verify only |

The package defines the binding type (`PasswordHasherBinding`). The worker implements it, and a contract test runs the package against the real worker entrypoint.

## Deploy your own hasher from a private repo

Install v0.2.0 or later and extend `BasePasswordHasher` from
`@indigo-stacks/better-auth-workers-hash/worker` in your private repository.
See the [complete setup and pepper backup rules](worker/README.md#deploy-your-own-hasher-from-a-private-repo).
The main client entry does not import the Worker runtime or Wasm.

## Development

```bash
pnpm install
pnpm check         # build the package, then type check both parts
pnpm test:run      # package tests and worker tests, in workerd
pnpm format:check
```

## Releasing the package

1. Bump `version` in `packages/better-auth-workers-hash/package.json`.
2. Push a tag that matches it, for example `v0.2.0`.
3. The `publish.yml` workflow publishes to npm with provenance.

## License

MIT. See [LICENSE](LICENSE).
