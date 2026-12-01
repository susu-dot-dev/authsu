# authsu

A self-hosted, passkey-only authentication service that runs as a Cloudflare Worker. An invitation creates an account with its first passkey. After signing in, the account owner can add a passkey on another device and keep access to the same apps.

It is written in Go, compiled to WebAssembly with [TinyGo](https://tinygo.org), and run on Cloudflare Workers through [`workers-go`](https://github.com/syumai/workers-go). Data lives in D1 (SQLite).

> **Status:** in development. Passkey registration and login, sessions, invitations, users, agents and API keys, organizations and sandboxes, an MCP endpoint (API keys and OAuth access tokens) and an OAuth 2.1 / OpenID Connect authorization server are built; what is deliberately not done is listed at the end of each design document. The Worker serves `/healthz` and the routes those documents describe.

## Requirements

| Tool | Version |
|---|---|
| Go | the version in `go.mod` |
| TinyGo | pinned in `tools.env` |
| golangci-lint | pinned in `tools.env` |
| Node.js and npm | Node 22.12 or later (Wrangler is the only JavaScript tooling) |
| make | any |

`make check-tools` fails if your TinyGo or golangci-lint differs from the pin. On Linux amd64, `npm run setup:ci` installs the pinned TinyGo into `.tools/` for you.

## Quick start

```console
make setup   # npm ci, go mod download, verify tool versions
make setup-local  # once: create .dev.vars with the local secrets, if missing
make dev     # migrate the local database and serve the Worker on :8787
curl http://localhost:8787/healthz
make check   # fast gate: format, tidy, vet, lint, tests, coverage
make ci      # everything CI runs, including e2e; slow, run once before committing
make help    # every target
```

Run the Worker through `make dev`, not `npx wrangler dev`: the Makefile applies migrations and overrides the relying party with `localhost` values, which Wrangler on its own does not.

**Schema changes:** migrations are append-only. Once a migration has been committed it is never edited; every schema change is a new, numbered migration file in `migrations/`. See [docs/DATABASE.md](docs/DATABASE.md) for the conventions and [docs/runbook.md](docs/runbook.md) for applying them to a deployment.

## Documentation

- Contributing, the scaffolding: how the project is built, checked, tested and shipped. Start with [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md), which links the rest:
  - [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): code structure and layering
  - [docs/TESTING.md](docs/TESTING.md): unit, coverage and e2e conventions
  - [docs/DATABASE.md](docs/DATABASE.md): migrations and D1 conventions
  - [docs/CI.md](docs/CI.md): lint, size budget, CI and supply chain
- [docs/runbook.md](docs/runbook.md): operating a deployment: configuration, migrations, deploying and upkeep.
- Design rationale (why, not a spec):
  - [docs/invitations_design.md](docs/invitations_design.md)
  - [docs/registration_design.md](docs/registration_design.md)
  - [docs/login_design.md](docs/login_design.md)
  - [docs/first_run_design.md](docs/first_run_design.md)
  - [docs/users_design.md](docs/users_design.md), [docs/secrets_design.md](docs/secrets_design.md)
  - [docs/permissions_design.md](docs/permissions_design.md), [docs/agents_design.md](docs/agents_design.md), [docs/orgs_design.md](docs/orgs_design.md)
  - [docs/oauth_design.md](docs/oauth_design.md): authsu as the OAuth 2.1 / OpenID Connect authorization server for its own API and the Pages app
  - [docs/mcp_design.md](docs/mcp_design.md)

## License

[MIT](LICENSE)
