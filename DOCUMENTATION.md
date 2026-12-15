# Sails — Technical Documentation

**Product:** Sails (internal code name: Rails)  
**Status:** Live on Arc Testnet  
**Documented:** 14 December 2026  
**Live app:** https://sails-web-production-1b17c629.up.railway.app  
**Live guide:** https://sails-web-production-1b17c629.up.railway.app/docs  
**Hosted documentation:** https://sails-docs.vercel.app

---

## 1. What Sails is

Sails is a social payments application for **test USDC on Arc Testnet**. It turns a
person's verified social identity into a payable destination:

- Sign in with **Privy** and get an embedded wallet.
- Claim a unique **Sails username** (`@alex`).
- Verify an external wallet and choose the default receiving address.
- Send or request USDC by username, Arc wallet address or Discord member.
- Review every payment, authorize it in your own wallet, and track it to settlement.
- Use the same account from the **web app**, **Discord** and **ChatGPT**.

The product is a testnet/simulation environment. It is not a production custody or
mainnet payments service. Every transfer is authorized by the user's wallet; Sails never
holds user funds.

### Branding vs. code naming

The public brand is **Sails**. The database, tables and source identifiers still use the
internal name **Rails** (`rails_users`, `rails_payments`, `@rails/backend`). This is
expected and does not affect behaviour.

---

## 2. Current live deployment

| Item | Value |
|---|---|
| Public app | `https://sails-web-production-1b17c629.up.railway.app` |
| Platform | Railway |
| Railway project | `Sails` |
| Project ID | `b1c4f863-e1f5-42b9-90fd-ed2b45f4b248` |
| Environment | `production` |
| Services | `sails-web` (public), `sails-api` (private), `Postgres` |
| Network | Arc Testnet, chain ID `5042002` |
| Settlement asset | Test USDC `0x3600000000000000000000000000000000000000` |
| Discord | Enabled |
| ChatGPT | Enabled |
| Payment providers | `mock`, `arc-testnet` |

Health endpoints:

```text
GET /api/v1/health   -> {"ok":true}
GET /api/v1/ready    -> {"ready":true}
GET /api/v1/config   -> public feature/integration status
```

The public web service proxies `/api/v1/*` and the OAuth discovery routes to the
private API service. Only the web service needs a public domain.

---

## 3. Architecture

```text
                       ┌──────────────────────────────┐
                       │          Browser             │
                       │  Next.js app + Privy SDK     │
                       └──────────────┬───────────────┘
                                      │ HTTPS
                       ┌──────────────▼───────────────┐
                       │        sails-web             │
                       │  Next.js 16 / React 19       │
                       │  public Railway service      │
                       │  rewrites /api/v1/* ───────┐ │
                       └────────────────────────────┼─┘
                                                    │ private network
                       ┌────────────────────────────▼─┐
                       │        sails-api             │
                       │  Node 22 + Express 5         │
                       │  auth, payments, Discord,    │
                       │  ChatGPT MCP, worker loop    │
                       └───────┬──────────────┬───────┘
                               │              │
                 ┌─────────────▼───┐   ┌──────▼──────────────┐
                 │  PostgreSQL 16  │   │  Arc Testnet RPC    │
                 │  Sails schema   │   │  viem public client │
                 └─────────────────┘   └─────────────────────┘

External:
  Privy        -> authentication, embedded wallets, linked social accounts
  Discord      -> OAuth identity linking + signed slash-command interactions
  ChatGPT      -> OAuth 2.1 + MCP connector (read-only account tools)
```

### Runtime responsibilities

| Component | Responsibility |
|---|---|
| `sails-web` | Server-rendered UI, public pages, Privy React provider, API rewrite/proxy |
| `sails-api` | REST API, sessions, wallet verification, payment state machine, Discord bot, ChatGPT MCP server |
| `Postgres` | Users, identities, destinations, payment intents, requests, audit, rate limits, OAuth grants |
| Background worker | Reconciliation of submitted payments, expiry, cleanup, security alerts |
| Arc RPC | Balance reads, transfer simulation, receipt verification, reorg checks |
| Privy | Login, embedded wallet, social account mirroring |
| Discord | Identity link, slash commands, private hand-off links |
| ChatGPT | Read-only balance/payment tools through MCP |

---

## 4. Technology stack

### Frontend (`sails-web`)

| Technology | Version / role |
|---|---|
| Next.js | `16.4.6`, App Router, standalone output |
| React | `19.3.1` |
| TypeScript | `~5.9.3` |
| Tailwind CSS | `3.4.x` |
| Privy React Auth | `@privy-io/react-auth` `3.52.x` — login + embedded wallet |
| viem | `2.58.x` — wallet/transaction helpers |
| Node.js | `>=22.13` |

Frontend routes found in the build:

```text
/                       landing page
/login                  Privy sign-in
/dashboard              account dashboard
/send                   create a payment
/receive                receive address, QR, external receipt import
/request                create a payment request
/requests               request inbox/outbox
/history                payment history
/payments/[id]          payment review/status
/security               sessions and account security
/connect/chatgpt        ChatGPT connection approval
/docs                   user guide
```

### Backend (`sails-api`)

| Technology | Version / role |
|---|---|
| Node.js | `>=22.13` (native ESM) |
| Express | `5.2.x` |
| PostgreSQL driver | `pg` `8.23.x` |
| Helmet | `8.1.x` — security headers |
| Privy Node SDK | `@privy-io/node` `0.42.x` |
| viem | `2.58.7` — Arc RPC, ABI encoding/decoding |
| MCP SDK | `@modelcontextprotocol/sdk` `1.32.2` |
| AJV | `8.20.x` — schema validation |

### Infrastructure

- **Railway**: project hosting, private networking, Postgres volume, health checks.
- **Docker**: production images built from multi-stage Dockerfiles.
- **PostgreSQL 16**: primary datastore, migrations applied on boot.
- **Arc Testnet**: EVM-compatible chain, chain ID `5042002`.

---

## 5. Repository / source layout

Recovered backend layout:

```text
backend/
  server.js                 boot: config, pool, migrate, worker, HTTP server
  package.json
  v1/
    app.js                  Express application, security middleware, routes
    config.js               environment validation
    db.js                   Postgres pool + migration runner
    shared.js               auditing, rate limits, transactions
    identity.js             registration/login/recovery/session routes
    identity-security.js    cookies, password proofs, session locking
    identity-discord.js     Discord OAuth login/link/unlink
    identity-wallet.js      wallet ownership challenges + destinations
    identity-resolution.js  username/Discord/wallet resolution
    privy.js                Privy sync, account mirroring
    privy-service.js        Privy API client
    privy-proof.js          account mutation proofs
    github-link.js          GitHub identity linking
    discord.js              bot commands + interaction endpoint
    register-commands.js    guild command registration
    payments.js             payment/request REST routes
    payment-engine.js       payment state machine + risk rules
    payment-providers.js    mock + Arc Testnet providers
    account-money.js        balances, inbound receipts
    chatgpt.js              OAuth 2.1 + MCP server
    worker.js               reconciliation/maintenance loop
    admin.js                operator routes
    contract.js             OpenAPI/error contract
    migrations/             12 SQL migrations
```

Frontend source was not present in the recovered image; only the compiled standalone
Next.js output was available.

---

## 6. Configuration

The API validates its environment at startup and refuses to boot with an invalid
combination. Do not commit real values.

### Core

| Variable | Required | Notes |
|---|---|---|
| `DATABASE_URL` | Yes | PostgreSQL connection string. Do not put `sslmode` in the URL; use `PG_CA_PEM` for verified TLS. |
| `APP_URL` | Yes | Exact public origin, e.g. `https://sails.example.com`. No path, query or trailing mismatch. |
| `PORT` | No | API port, default `4000`. |
| `APP_ENV` | No | `development`, `test` or `staging`. Default `development`. |
| `NODE_ENV` | No | `production` is only accepted together with `APP_ENV=staging`. |
| `RATE_LIMIT_SECRET` | Staging | At least 32 characters. Used for HMAC rate-limit keys. |
| `TRUSTED_PROXY_IP` | No | Only set when a trusted reverse proxy supplies the client IP. |
| `PG_CA_PEM` | No | CA certificate for verified Postgres TLS. |

### Payments

| Variable | Required | Notes |
|---|---|---|
| `PAYMENT_PROVIDER` | No | `mock` (default) or `arc-testnet`. |
| `ARC_TESTNET_RPC` | No | HTTPS RPC URL. Default `https://rpc.testnet.arc.io`. |
| `HOURLY_INTENT_LIMIT` | No | Default `15`, max `1000`. |
| `DAILY_AMOUNT_LIMIT_ATOMIC` | No | Default `200000000` atomic units (200 USDC), max `1000000000`. |

### Privy

| Variable | Required | Notes |
|---|---|---|
| `PRIVY_APP_ID` | Yes (Privy mode) | Public app ID. |
| `PRIVY_APP_SECRET` | Yes (Privy mode) | Server secret. Never expose to the browser. |

When both are absent and `APP_ENV=test`, the API falls back to fixture auth.

### Discord

| Variable | Required | Notes |
|---|---|---|
| `DISCORD_CLIENT_ID` | Yes for Discord | 16–20 digit application ID. |
| `DISCORD_CLIENT_SECRET` | Yes for OAuth login | OAuth2 client secret. |
| `DISCORD_PUBLIC_KEY` | Yes | 64 hex characters, used to verify interaction signatures. |
| `DISCORD_TEST_GUILD_ID` | Yes | Guild where commands are registered and interactions are accepted. |
| `DISCORD_BOT_TOKEN` | Command registration only | Used by `register-commands.js`; not needed by the interaction endpoint. |
| `DISCORD_REDIRECT_URI` | No | If set, must equal `${APP_URL}/api/v1/identities/discord/callback`. |

### ChatGPT

| Variable | Required | Notes |
|---|---|---|
| `CHATGPT_OAUTH_CLIENT_ID` | Yes to enable | 8–128 chars `[A-Za-z0-9_-]`. |
| `CHATGPT_OAUTH_REDIRECT_URI` | Yes to enable | Must match ChatGPT's official connector redirect URI exactly. |

Both must be set for the ChatGPT connector to start. The app validates the redirect
against:

```text
https://chatgpt.com/connector_platform_oauth_redirect
https://chatgpt.com/connector/oauth/<client-id>
```

---

## 7. Account and identity model

### Tables

| Table | Purpose |
|---|---|
| `rails_users` | Account, status, username, Privy DID, embedded wallet address |
| `rails_sessions` | Hashed session tokens, expiry, revocation, Privy session ID |
| `rails_identities` | Linked Discord/GitHub/social identities |
| `rails_destinations` | Verified receiving wallets; one default per user/network |
| `rails_wallet_challenges` | Short-lived wallet ownership challenges |
| `rails_link_grants` | One-time Discord linking codes |
| `rails_oauth_states` | Discord OAuth state/PKCE records |

### Sign-in flow (Privy)

1. The browser signs in with Privy (email, social or wallet).
2. The frontend posts the Privy access token to `/api/v1/auth/privy`.
3. The API verifies the token with Privy, then creates or updates the local user.
4. Linked social accounts are mirrored into `rails_identities`.
5. An embedded Ethereum wallet is recorded as `embedded_address` and as a receiving
   destination.
6. A Sails session cookie is issued. Session tokens are stored hashed.

Legacy password routes exist in the backend but are disabled when `authMode=privy`;
requests return `404 Use your Privy account.`

### Username

- Usernames are unique and resolved case-insensitively.
- A username is required to request USDC by username.
- Resolution maps `@name` to a user, their active identity and default wallet.

### Wallet verification

1. `POST /api/v1/payment-destinations/challenge` creates a nonce/message.
2. The user signs the message with the wallet.
3. `POST /api/v1/payment-destinations` verifies the signature and ownership.
4. The address becomes a destination; the first one becomes default.
5. `POST /api/v1/payment-destinations/:id/default` switches the default.

An address can only be claimed once across the platform.

---

## 8. Payment lifecycle

### Creating a payment

`POST /api/v1/payment-intents` requires `Idempotency-Key: <uuid>` and exactly one
recipient selector:

```json
{
  "recipientUsername": "alex",
  "provider": "arc-testnet",
  "amount": "25.00"
}
```

Allowed selectors:

- `recipientUsername`
- `recipientAddress`
- `recipientDiscordId`
- `startId` (Discord hand-off)
- `requestId` (accept a request; amount/provider are inherited)

Amount rules: 0.000001 to 100 USDC, up to six decimals.

### State machine

```text
AWAITING_AUTHORIZATION
        │ wallet signature
        ▼
    AUTHORIZED
        │ browser broadcasts / worker discovers
        ▼
    SUBMITTED
        │ 3 confirmations + independent verification
        ▼
     SETTLED

Any active state -> FAILED | EXPIRED | REORG_DETECTED | REQUIRES_REVIEW
```

### Authorization

The sender signs a human-readable message containing:

- origin, environment, intent ID
- sender account and wallet
- recipient username / Discord ID and wallet
- amount in USDC and atomic units
- platform fee (0), chain ID, token address
- gas note, expiry, nonce

The signature is verified with `viem.verifyMessage`. No social identifiers are written
on-chain.

### Transaction binding

The transfer calldata is the standard ERC-20 `transfer(to, amount)` followed by an
extra 32-byte commitment derived from:

```text
sha256("rails-arc-payment-v1|" + intentId + "|" + challengeNonce)
```

This binds the exact authorized intent to the transaction. The exact bytes are simulated
with the RPC before the wallet is asked to sign/broadcast.

### Verification and confirmation

The provider checks:

- chain ID is `5042002`
- transaction `from`, `to`, `value`, calldata and nonce match
- the receipt exists at a block after the anchor block
- exactly one matching `Transfer` log exists, not removed
- the block hash is still canonical
- at least 3 confirmations
- receipt status is `success`

If the browser closes after broadcast, the worker scans logs for the sender/recipient
pair and recovers the transaction. Reorg evidence is preserved as
`REORG_DETECTED`/`REQUIRES_REVIEW` instead of settling.

### Payment requests

- `POST /api/v1/payment-requests` with `Idempotency-Key`.
- Requests expire; status is `OPEN`, `ACCEPTED`, `DECLINED` or `EXPIRED`.
- Limits: 5 requests per hour and no duplicate open/declined request to the same target
  in 24 hours.
- The target accepts by creating a payment with `requestId`.

### Receiving

- `GET /api/v1/wallet/balance` reads the default destination's USDC balance.
- `GET /api/v1/wallet/receipts` lists imported inbound transfers.
- `POST /api/v1/wallet/receipts { "hash": "0x..." }` verifies an Arc transaction hash,
  confirms it contains USDC sent to a wallet the user owns, and stores the receipt.

---

## 9. Discord integration

### What it does

Discord is both an identity provider and a command surface:

- `/link` — connect a Discord account to a Sails account.
- `/send` — choose a member and open a private Sails payment review.
- `/request` — choose a member and open a private request.
- `/profile`, `/history`, `/balance` — private links into Sails.
- `/help` — usage help.

The bot never moves money. It only creates a short-lived hand-off link; the user must
still open Sails, review and authorize with their wallet.

### Discord application setup

1. Create an application at <https://discord.com/developers/applications>.
2. Copy the **Application ID** into `DISCORD_CLIENT_ID`.
3. Copy the **Public Key** into `DISCORD_PUBLIC_KEY`.
4. Create/copy the **OAuth2 Client Secret** into `DISCORD_CLIENT_SECRET`.
5. Create a bot and copy its token; use it only for command registration
   (`DISCORD_BOT_TOKEN`).
6. Create a test guild and copy its ID into `DISCORD_TEST_GUILD_ID`.
7. Add the OAuth redirect:

   ```text
   https://<your-domain>/api/v1/identities/discord/callback
   ```

8. Set the **Interactions Endpoint URL**:

   ```text
   https://<your-domain>/api/v1/integrations/discord/interactions
   ```

   Discord will send a signed `PING`; the API must be running and correctly configured
   for verification to succeed.

9. Install the app into the guild with scopes `bot` and `applications.commands`. The API
   exposes the generated install URL in `GET /api/v1/config`.

### Register slash commands

Command registration is a separate one-off step:

```bash
cd backend
DISCORD_CLIENT_ID=... \
DISCORD_TEST_GUILD_ID=... \
DISCORD_BOT_TOKEN=... \
node v1/register-commands.js
```

It calls:

```text
PUT https://discord.com/api/v10/applications/{app}/guilds/{guild}/commands
```

and registers the command definitions from `v1/discord.js`.

### Interaction security

- The raw request body is read with `express.raw` **before** JSON parsing, so the
  Ed25519 signature covers the exact bytes Discord sent.
- Signature header: `X-Signature-Ed25519`; timestamp: `X-Signature-Timestamp`.
- Timestamps older/newer than 5 minutes are rejected.
- The application ID, guild ID, user ID and command name are validated.
- Replays are rejected by the unique `rails_discord_interactions` row per interaction ID.
- A pre-verification rate limiter bounds total work; signed users have a separate limit
  (8 commands/minute).
- Responds within Discord's deadline; if the DB is busy it acknowledges with a private
  "busy" message and no financial action.

### Linking flow

```text
Discord /link
   -> one-time link grant (10 min)
   -> https://<app>/dashboard?link=<token>
   -> user signs in / is already signed in
   -> Sails verifies grant + password/Privy proof
   -> rails_identities row links Discord user ID
```

Login with Discord is only possible after linking; an unknown Discord account gets
"Sign in with your Rails password and link Discord first."

### Hand-off flow

```text
/send @member
   -> resolve both Discord IDs to active Sails users + verified wallets
   -> create rails_social_starts row (10 min)
   -> private reply: https://<app>/send?start=<id>
   -> user reviews, authorizes and broadcasts in Sails
```

Commands are private (`flags: 64`) and disallow mentions.

---

## 10. ChatGPT integration

### What it does

Sails exposes a **read-only MCP server** so ChatGPT can answer questions about the
connected user's testnet account:

| Tool | Description |
|---|---|
| `get_balance` | USDC balance of the default Arc Testnet receiving wallet |
| `get_payment_status` | Status of one payment by UUID |
| `get_transaction_history` | Ten latest payments involving the user |
| `open_rails_guide` | Link to the Sails guide and review instructions |

All tools are annotated read-only, non-destructive and idempotent. ChatGPT cannot create,
authorize or broadcast payments. Financial actions always happen on the Sails website.

### Protocol endpoints

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/oauth-protected-resource` | Protected-resource metadata |
| `GET /.well-known/oauth-authorization-server` | Authorization-server metadata |
| `GET /api/v1/chatgpt/authorize` | OAuth authorization (PKCE, S256) |
| `POST /api/v1/chatgpt/token` | Authorization-code exchange |
| `POST /api/v1/chatgpt/mcp` | MCP Streamable HTTP endpoint |
| `GET /api/v1/chatgpt/connection` | Signed-in user's connection status |
| `DELETE /api/v1/chatgpt/connection` | Revoke ChatGPT access |

### OAuth model

- Public client (`token_endpoint_auth_methods_supported: ["none"]`).
- Authorization code + PKCE `S256`.
- Scope: `rails.account.read`.
- Access token: 43-character opaque token, stored only as a digest, 1 hour lifetime.
- Authorization codes: 90-second lifetime, single use.
- The consent page is `/connect/chatgpt?request=<id>`; the user must be signed in.
- The `iss` parameter is included in the redirect.
- Revoking the connection deletes the grant; the user's session is also checked on every
  MCP call, so signing out/revoking sessions invalidates access.

### Enabling the connector

1. Create the ChatGPT/OpenAI connector for Sails.
2. Set `CHATGPT_OAUTH_CLIENT_ID` and `CHATGPT_OAUTH_REDIRECT_URI` to the exact values
   shown by OpenAI.
3. Restart the API.
4. Confirm `GET /api/v1/config` reports `chatgptEnabled: true`.
5. In ChatGPT, add the Sails connector, sign in when prompted, review the requested
   scope, and approve.
6. To disconnect, use **Connected accounts** on the Sails dashboard or
   `DELETE /api/v1/chatgpt/connection`.

### MCP behavior

- Requires `Authorization: Bearer <token>`.
- Accepts `POST` only.
- Allows origins `APP_URL` and `https://chatgpt.com`.
- Rate limits: 120 requests/minute per IP, 30/minute per user.
- Returns JSON responses (`enableJsonResponse: true`), no server-side session.

---

## 11. API reference

All routes are under `/api/v1`. Mutating requests must be JSON and must come from
`APP_URL` (Origin check). Responses are `no-store` and include `X-Request-Id`.

### Public

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness |
| GET | `/ready` | Worker/readiness check |
| GET | `/config` | Public integrations/payment config |
| GET | `/openapi.json` | OpenAPI document |

### Auth / account

| Method | Path | Purpose |
|---|---|---|
| POST | `/auth/privy` | Exchange Privy token for a Sails session |
| GET | `/auth/settings` | Auth mode, Privy app ID, linked platforms |
| GET | `/auth/sessions` | List sessions |
| DELETE | `/auth/sessions/:id` | Revoke a session |
| POST | `/auth/logout` | Sign out |
| GET | `/users/me` | Current profile |
| PATCH | `/users/me` | Update username/profile |
| DELETE | `/users/me` | Delete account |
| GET | `/security-events` | Recent audit events for the user |

Legacy password endpoints (`/auth/register`, `/auth/login`, `/auth/recover`,
`/auth/password`, `/auth/discord`) exist but are disabled in Privy mode.

### Identities and wallets

| Method | Path | Purpose |
|---|---|---|
| GET | `/identities` | List linked identities |
| DELETE | `/identities/:id` | Unlink identity (with proof) |
| POST | `/identities/discord/connect` | Start Discord link OAuth |
| GET | `/identities/discord/callback` | Discord OAuth callback |
| POST | `/identities/privy/sync` | Re-sync Privy profile |
| POST | `/identities/github/challenge` | Start GitHub link |
| POST | `/identities/github/verify` | Verify GitHub proof |
| GET | `/payment-destinations` | List receiving wallets |
| POST | `/payment-destinations/challenge` | Create wallet proof challenge |
| POST | `/payment-destinations` | Verify and save wallet |
| POST | `/payment-destinations/:id/default` | Set default wallet |
| DELETE | `/payment-destinations/:id` | Remove wallet |

### Payments and requests

| Method | Path | Purpose |
|---|---|---|
| POST | `/payment-intents` | Create a payment (Idempotency-Key) |
| GET | `/payment-intents/:id` | Read a payment |
| POST | `/payment-intents/:id/estimate` | Estimate network fee |
| POST | `/payment-intents/:id/authorize` | Submit wallet authorization |
| POST | `/payment-intents/:id/prepare` | Prepare/simulate transaction |
| POST | `/payment-intents/:id/submission` | Report broadcast hash |
| POST | `/payment-intents/:id/cancel` | Cancel |
| GET | `/transactions` | Paginated payment history |
| POST | `/payment-requests` | Create a request |
| GET | `/payment-requests` | List requests |
| POST | `/payment-requests/:id/accept` | Accept request |
| POST | `/payment-requests/:id/decline` | Decline request |
| GET | `/wallet/balance` | USDC balance |
| GET | `/wallet/receipts` | Imported inbound receipts |
| POST | `/wallet/receipts` | Verify/import a transaction hash |
| GET | `/notifications` | Notifications |
| POST | `/notifications/read` | Mark all read |

### Integrations

| Method | Path | Purpose |
|---|---|---|
| POST | `/integrations/discord/interactions` | Discord signed interactions |
| GET | `/social-starts/:id` | Resolve a Discord hand-off |
| GET | `/chatgpt/connection` | ChatGPT connection status |
| DELETE | `/chatgpt/connection` | Revoke ChatGPT |
| GET | `/chatgpt/connect/:id` | Read consent request |
| POST | `/chatgpt/connect/:id` | Approve/deny consent |

---

## 12. Security model

### Controls present

- Helmet headers, `no-referrer`, no `X-Powered-By`.
- Strict JSON body limits (`24kb` API, `16kb` MCP, `4kb` token, `32kb` raw Discord).
- Origin check on all non-GET API requests.
- HMAC-keyed IP rate limits, separate tighter limits for auth.
- Per-user Discord and ChatGPT limits.
- Session cookies are `HttpOnly`, `Secure` on HTTPS, `SameSite=Lax`.
- Session tokens, OAuth state, PKCE verifiers, link grants and API tokens are stored as
  SHA-256 digests.
- Idempotency keys are fingerprinted; a reused key with different details is rejected.
- Payment rows lock participants and re-check session revocation before commit.
- Authorization signatures are bound to the exact intent; transaction calldata is
  intent-bound and simulated before release.
- Independent on-chain verification with confirmations and reorg detection.
- Audit table for security-relevant actions and alerts for repeated denials.
- No secrets, social IDs or personal data are placed on-chain.

### Operational warnings

- The recovered container environment contained live-looking Privy and database
  credentials. **Rotate them.**
- The current configuration recognizes only `development`, `test` and `staging` for
  `APP_ENV`. A Railway production deployment therefore uses `APP_ENV=staging` with
  `NODE_ENV=production`; document this explicitly in the runbook.
- The service is a testnet/simulation product. Do not enable mainnet assets without a
  separate security review.

### Recommended before real users

- Rotate all credentials and remove them from image/container metadata.
- Add automated backup verification for Postgres.
- Add alert delivery (Discord webhook/email) on top of `rails_alerts`.
- Add CSP and HSTS at the proxy.
- Add MFA/passkey policy for operator accounts.
- Commission an independent review of the payment state machine and Arc verification.

---

## 13. Database

### Main tables

| Group | Tables |
|---|---|
| Accounts | `rails_users`, `rails_sessions`, `rails_identities`, `rails_destinations` |
| Auth proofs | `rails_wallet_challenges`, `rails_link_grants`, `rails_oauth_states` |
| Payments | `rails_payments`, `rails_payment_requests`, `rails_payment_submissions` |
| Risk | `rails_payment_risk` |
| Receipts | `rails_inbound_receipts` |
| Integrations | `rails_discord_interactions`, `rails_social_starts`, `rails_bot_installations`, `rails_chatgpt_authorizations` |
| Operations | `rails_controls`, `rails_audit`, `rails_alerts`, `rails_worker`, `rails_rate_windows`, `rails_notifications`, `rails_migrations` |
| Wallet proofs | `rails_wallet_action_proofs` |

### Migrations

The API runs migrations automatically at boot (except `staging`). Migrations are:

- sorted by filename
- applied inside a transaction under a Postgres advisory lock
- recorded with a SHA-256 digest
- refused if an already-applied migration changed

---

## 14. Local development

### Prerequisites

- Node.js 22.13+
- PostgreSQL 16+
- Privy app (app ID + secret)
- Optional: Discord test app, ChatGPT connector, Arc RPC access

### Backend

```bash
cd backend
npm install

export DATABASE_URL="postgresql://user:pass@localhost:5432/rails"
export APP_URL="http://localhost:3000"
export PRIVY_APP_ID="..."
export PRIVY_APP_SECRET="..."
export PAYMENT_PROVIDER="mock"
export APP_ENV="development"

npm start
```

The API listens on `PORT` (default `4000`) and prints:

```json
{"event":"rails_listening","port":4000,"provider":"mock"}
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The web app runs on port 3000 and proxies `/api/v1/*` to the API.

### Docker Compose

The original project used:

```text
.dev/compose.local.yaml
.dev/compose.expansion.local.yaml
.dev/local.env
```

with services `web`, `api`, `db`. These files were not recovered. Recreate them from the
configuration reference above.

---

## 15. Deployment

### Railway (current)

1. Link the repo/directory:

   ```bash
   railway link -p <project-id> -e <environment-id>
   ```

2. Set variables per service. At minimum:

   - `sails-api`: `DATABASE_URL`, `APP_URL`, `PRIVY_APP_ID`, `PRIVY_APP_SECRET`,
     `RATE_LIMIT_SECRET`, `APP_ENV`, `NODE_ENV`, `PAYMENT_PROVIDER`,
     `DISCORD_*`, `CHATGPT_*`
   - `sails-web`: `NEXT_PUBLIC_PRIVY_APP_ID` / Privy public config, API base if used

3. Deploy:

   ```bash
   railway up --service sails-api
   railway up --service sails-web
   ```

4. Verify:

   ```bash
   curl https://<web-domain>/api/v1/health
   curl https://<web-domain>/api/v1/ready
   curl https://<web-domain>/api/v1/config
   ```

5. Set the `sails-api` health check to `/api/v1/ready`.

### Docker

Both services are Node 22 apps. The API image should:

- install production dependencies
- run as a non-root user
- expose `4000`
- start with `node server.js`

The web image should:

- build with `next build` (standalone output)
- expose `3000`
- start with `node server.js`

### Documentation site (Vercel)

`site/index.html` is a static page with no build step. Deploy it with:

```bash
cd site
vercel deploy --prod --yes
```

No authentication gate is required for this documentation page.

---

## 16. Operations runbook

### Health

- `/api/v1/health` should return `{"ok":true}`.
- `/api/v1/ready` requires a worker heartbeat within 2 minutes.

### Logs

The API logs structured JSON, for example:

```json
{"event":"rails_listening","port":4000,"provider":"arc-testnet"}
{"event":"security_alert","action":"payment.reconciliation_required","observations":1}
{"event":"provider_unavailable","count":2}
{"event":"request_failed","status":500,"correlationId":"..."}
```

Use `X-Request-Id`/`correlationId` to trace a user report.

### Worker

Every 10 seconds the worker:

- reconciles submitted payments
- expires stale intents and requests
- prunes ephemeral identity/OAuth/rate-limit rows
- aggregates security events into `rails_alerts`
- updates `rails_worker.updated_at`

### Incident checklist

1. Check `/ready` and the worker heartbeat.
2. Check `rails_alerts` and recent `rails_audit` rows.
3. Check Arc RPC availability/chain ID.
4. Check Postgres connections and disk.
5. If payments are stuck, do not manually mark them settled; inspect
   `rails_payment_submissions` and re-run reconciliation.
6. Rotate credentials if exposure is suspected.

---

## 17. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| API exits at boot with "Unsupported APP_ENV" | `APP_ENV=production` | Use `APP_ENV=staging` with `NODE_ENV=production` |
| "Invalid APP_URL" | URL has a path, query or trailing mismatch | Use the exact origin only |
| "Missing migration changed" | An applied SQL file was edited | Add a new migration instead |
| Discord endpoint verification fails | Wrong public key or body parsed before signature | Use the exact application public key; keep `express.raw` first |
| Discord says "Both members need a connected Discord account" | Missing link or verified wallet | Link Discord and verify a receiving wallet |
| ChatGPT connector unavailable | OAuth env vars missing/invalid | Set both `CHATGPT_*` variables and restart |
| `invalid_grant` on token exchange | Code expired (90s), reused, or PKCE mismatch | Restart the connection flow |
| Payment stuck `AUTHORIZED` | Wallet did not broadcast or RPC lag | Report the hash; the worker will discover it |
| `REORG_DETECTED` | Block hash changed | Wait for review; do not resubmit blindly |
| Balance unavailable | Arc RPC down or wrong chain | Check `ARC_TESTNET_RPC` and chain ID |

---

## 18. Future Edition roadmap

These are proposed next steps, clearly separated from the shipped behaviour above.

### Near term

- Restore the frontend source into version control and add CI.
- Rotate and move all credentials into a managed secret store.
- Add automated Postgres backups and restore drills.
- Add Discord/email alert delivery for `rails_alerts`.
- Add end-to-end tests for Discord linking, hand-off, and ChatGPT OAuth.
- Add observability: structured traces, payment funnel metrics, RPC latency.

### Product expansion

- Multi-network support behind an explicit provider registry (do not hard-code one chain).
- Production-grade payment provider with webhooks, idempotent settlement and dispute
  handling.
- Saved contacts and address book with privacy controls.
- Richer request workflows: partial payment, expiry reminders, decline reasons.
- Notification preferences and inbox push.
- Team/merchant accounts with roles and approval policies.
- Passkey/WebAuthn login and step-up authorization for high-value payments.

### ChatGPT edition

- Add write-capable tools only behind a separate, explicitly approved OAuth scope.
- Draft-only payment creation (no broadcast) followed by a mandatory Sails review.
- Request creation from ChatGPT with user confirmation.
- Richer read tools: request status, contacts, receipts.

### Platform edition

- Public developer API with scoped keys and audit.
- Webhooks for payment and request events.
- Embeddable payment links/buttons.
- Self-serve integration management for Discord and ChatGPT.

---

## 19. Source recovery notes

The original working copy at `/home/chief/rails-v1` was deleted. The surviving Docker
images contained:

- `rails-v1-api:expansion-check` — full backend source at `/app/backend` (recovered).
- `rails-v1-web:expansion-check` — compiled Next.js standalone output only
  (`/app/frontend`), no TypeScript source.
- `postgres:16-alpine` — the data volume, if still attached, contains the live schema.

The backend source in `source/api/` is the recovered API. It is close to, but may not be
identical to, the final Railway release `9bc86a4` (the live `/api/v1/config` response
contains a few newer fields). Treat the live deployment as the source of truth for
behaviour until the frontend and final backend commit are restored.

**Never commit** `.env`, `local.env`, database dumps, private keys or Privy secrets.
