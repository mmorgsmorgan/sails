# Sails — Source Recovery & Documentation

Hosted documentation: **https://sails-docs.vercel.app**

This repository contains:

- `site/index.html` — the standalone documentation page hosted on Vercel.
- `DOCUMENTATION.md` — the full technical documentation.
- `source/api/` — the backend source recovered from the `rails-v1-api:expansion-check` Docker image.
- `source/web-package.json` — the frontend dependency manifest recovered from the `rails-v1-web:expansion-check` image.

## What Sails is

Sails (formerly developed under the internal name **Rails**) is a social stablecoin
payments app on **Arc Testnet**. Users sign in with Privy, claim a username, verify a
receiving wallet, then send, receive and request test USDC by username, wallet address,
Discord member or ChatGPT.

- Live app: https://sails-web-production-1b17c629.up.railway.app
- Live guide: https://sails-web-production-1b17c629.up.railway.app/docs
- Railway project: `Sails` (`b1c4f863-e1f5-42b9-90fd-ed2b45f4b248`)
- Services: `sails-web`, `sails-api`, `Postgres`

## Important recovery note

The original working directory `/home/chief/rails-v1` no longer exists. This copy was
recovered from the surviving Docker images. The **backend JavaScript source was fully
present** in the image and is included here. The frontend exists only as a compiled
Next.js build in the image, so the frontend source is not included; restore it from the
original working copy, a Git remote, or a filesystem backup before making UI changes.

## Secrets warning

Container environment variables exposed live credentials during recovery. Rotate the
Privy app secret, the Postgres password, and `RATE_LIMIT_SECRET` before any further
deployment. No secrets are committed to this repository.
