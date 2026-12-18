# Deploy Hermite

Hermite is two services:

| Service      | Hosts                          | Where to run it                       |
| ------------ | ------------------------------ | ------------------------------------- |
| Next.js      | signup/login UI, `/api/auth/*`, `/api/domains/*`, dashboard | **Vercel** (serverless, scales to zero) |
| Go backend   | `/api/tasks`, `/api/findings`, agent engine, planner, runner | **Fly.io** / **Railway** / any VM with Docker |
| Postgres     | all data                       | **Neon** (serverless Postgres)        |
| Managed Auth | signup, sessions, JWTs         | **Neon Managed Auth** (Stack Auth)    |
| LLM          | agent reasoning                | **Anthropic** (one shared key)        |

## One-time setup (any environment)

1. **Neon project**
   - Sign up at [console.neon.tech](https://console.neon.tech)
   - Create a project; note the pooled connection string
   - Enable **Neon Auth** on the project; copy the generated `NEON_AUTH_BASE_URL`, `NEON_AUTH_JWKS_URL`
2. **Anthropic key**
   - Grab a standard API key (`sk-ant-api03-…`) or a Claude.ai user key (`sk-ant-usr-…`)
3. **Cookie secret**
   - `openssl rand -base64 32` → `NEON_AUTH_COOKIE_SECRET`
4. **Runner secret**
   - `openssl rand -hex 32` → `HERMITE_RUNNER_TOKEN`

Keep all five values somewhere safe; they will be set as secrets in each deploy target.

## Frontend: Vercel

```bash
cd web
npx vercel link               # one-time
npx vercel env add DATABASE_URL        production
npx vercel env add NEON_AUTH_BASE_URL  production
npx vercel env add NEON_AUTH_JWKS_URL  production
npx vercel env add NEON_AUTH_COOKIE_SECRET production
npx vercel env add AUTOPENTEST_API     production   # URL of the deployed Go backend
npx vercel --prod
```

`web/vercel.json` is already configured with the right build + install commands.

## Backend: Fly.io

Fly supports running the Go binary directly out of the existing `Dockerfile`.

```bash
cd /path/to/Hermite
fly launch --config fly.toml --no-deploy
fly secrets set HERMITE_PG_DSN="postgresql://..."
fly secrets set NEON_AUTH_JWKS_URL="https://..."
fly secrets set NEON_AUTH_BASE_URL="https://..."
fly secrets set ANTHROPIC_API_KEY="sk-ant-..."
fly secrets set HERMITE_RUNNER_TOKEN="$(openssl rand -hex 32)"
fly deploy
```

Once the app has a URL, go back to Vercel and set `AUTOPENTEST_API` to it.

### Sandbox mode on Fly

Fly's default runtime does not give you Docker-in-Docker. For MVP, keep
`HERMITE_SANDBOX=off` on Fly — agents run as the Go process. For a real
production rollout, provision a dedicated VM (Hetzner, Lightsail, bare metal)
with `docker` available and set `HERMITE_SANDBOX=required`; the Go backend
will then spawn one isolated `hermite-worker:local` container per task. Build
those images first:

```bash
docker compose --profile build-only build hermite-worker hermite-egress-proxy
```

## Alternatives

- **Railway** instead of Fly: push the repo, set the same secrets, works out of the box.
- **Self-hosted** everything: see `.env.docker.example` and `docker-compose.yml` for the full stack — Postgres + Go backend + worker + egress proxy, all local.
- **Vercel-only (Hermite-as-SaaS lite)**: strip the Go backend, port the `/api/tasks` and `/api/findings` endpoints to Next.js API routes on top of Neon. Loses sandboxed scanning but keeps the signup → domain → dashboard flow fully serverless.

## Secret rotation

- **Anthropic key**: `fly secrets set ANTHROPIC_API_KEY=...` and `npx vercel env add` the same value, then redeploy both.
- **Neon password**: Neon console → Project → Roles → reset. Update `DATABASE_URL` and `HERMITE_PG_DSN` on both targets.
- **Cookie secret**: changing this signs every user out. Only rotate when you believe the secret is leaked.
