import { randomUUID, timingSafeEqual } from 'node:crypto';
import { claimsFor, socialPlatforms } from './privy-service.js';
import { consumeLimit } from './shared.js';
import { registerGithub } from './github-link.js';
import { accountMutationProof } from './privy-proof.js';
import { lockSession, validId } from './identity-security.js';
import { isAddress, zeroAddress } from 'viem';
import {
  audit,
  digest,
  emailKey,
  fail,
  fields,
  matchesPassword,
  newToken,
  publicUser,
  requireSession,
  transaction,
  validToken,
} from './identity-security.js';

async function verifiedProfile(service, did) {
  let profile;
  try {
    profile = await service.profile(did);
  } catch {
    throw fail(503, 'Privy could not confirm your accounts. Try again.');
  }
  if (profile.id !== did || !Array.isArray(profile.linked_accounts))
    throw fail(502, 'Invalid Privy account response.');
  return profile.linked_accounts;
}

async function mirrorAccounts(db, req, user, accounts) {
  const connected = accounts.flatMap((a) => {
    const platform = a.type === 'telegram' ? 'telegram' : a.type.replace(/_oauth$/, '');
    if (!socialPlatforms.includes(platform)) return [];
    const subject = a.type === 'telegram' ? a.telegram_user_id : a.subject;
    if (typeof subject !== 'string' || !subject)
      throw fail(502, 'Privy returned an incomplete identity.');
    return [{ platform, subject, name: a.username || a.name || a.email || null }];
  });
  const { rows } = await db.query(
    'SELECT * FROM rails_identities WHERE user_id=$1 AND external_user_id IS NOT NULL FOR UPDATE',
    [user.id],
  );
  for (const row of rows) {
    // An operator-disabled subject remains reserved even after a provider refresh.
    if (
      row.source === 'privy' &&
      row.status === 'active' &&
      !connected.some((a) => a.platform === row.platform && a.subject === row.external_user_id)
    ) {
      await db.query(
        "UPDATE rails_identities SET status='disabled', external_user_id=NULL, username=NULL WHERE id=$1",
        [row.id],
      );
      await audit(db, req, user.id, 'identity.unlinked', row.id);
    }
  }
  for (const a of connected) {
    const existing = rows.find((r) => r.platform === a.platform && r.external_user_id === a.subject);
    if (existing) {
      if (existing.username !== a.name || existing.source !== 'privy') {
        await db.query("UPDATE rails_identities SET username=$2,source='privy' WHERE id=$1", [
          existing.id,
          a.name,
        ]);
      }
    } else {
      const id = randomUUID();
      await db.query(
        "INSERT INTO rails_identities(id,user_id,platform,external_user_id,username,source) VALUES($1,$2,$3,$4,$5,'privy')",
        [id, user.id, a.platform, a.subject, a.name],
      );
      await audit(db, req, user.id, 'identity.linked', id);
    }
  }
  const wallet = accounts.find(
    (a) =>
      a.type === 'wallet' &&
      a.chain_type === 'ethereum' &&
      a.wallet_client_type === 'privy' &&
      a.connector_type === 'embedded' &&
      (a.wallet_index ?? 0) === 0 &&
      a.user_can_sign !== false,
  );
  if (wallet && isAddress(wallet.address) && wallet.address.toLowerCase() !== zeroAddress) {
    const address = wallet.address.toLowerCase();
    if (user.embedded_address && user.embedded_address !== address)
      throw fail(409, 'Your verified payment wallet has changed. Contact support.');
    if (!user.embedded_address) {
      await db.query('UPDATE rails_users SET embedded_address=$2 WHERE id=$1', [user.id, address]);
    }
    // An account that migrated with an external wallet keeps its existing default.
    const saved = await db.query(
      `INSERT INTO rails_destinations(id,user_id,address,is_default)
        SELECT $1,$2,$3,NOT EXISTS(SELECT 1 FROM rails_destinations WHERE user_id=$2 AND is_default)
        WHERE NOT EXISTS(SELECT 1 FROM rails_destinations WHERE user_id=$2 AND address=$3) RETURNING id`,
      [randomUUID(), user.id, address],
    );
    if (saved.rowCount) await audit(db, req, user.id, 'wallet.verified', saved.rows[0].id);
  }
}

export function registerPrivy(router, deps) {
  const { config, pool } = deps;
  router.get('/auth/settings', async (_req, res) => {
    const platforms = config.privy ? await config.privy.platforms() : [];
    res.json({ mode: config.authMode || 'legacy', appId: config.privy?.appId || null, platforms });
  });
  if (config.authMode !== 'privy') return;

  registerGithub(router, deps);
  router.delete('/identities/:id', requireSession(deps), async (req, res) => {
    if (!validId(req.params.id)) throw fail(404, 'Connection not found.');
    await accountMutationProof(req, deps, 'disconnect identity ' + req.params.id);
    await transaction(pool, async (db) => {
      await lockSession(db, req.auth);
      const removed = await db.query(
        `UPDATE rails_identities SET status='disabled',external_user_id=NULL,username=NULL
        WHERE id=$1 AND user_id=$2 AND status='active' AND source<>'privy' RETURNING id`,
        [req.params.id, req.auth.userId],
      );
      if (!removed.rowCount) throw fail(409, 'Use the provider to disconnect this account.');
      await audit(db, req, req.auth.userId, 'identity.unlinked', req.params.id);
    });
    res.sendStatus(204);
  });

  // Legacy entry points must never establish a second authority in a Privy deployment.
  router.use((req, _res, next) => {
    if (
      /^\/auth\/(register|login|recover|password|discord)\/?$/i.test(req.path) ||
      (/^\/identities(\/|$)/i.test(req.path) &&
        req.method !== 'GET' &&
        req.path !== '/identities/privy/sync') ||
      req.path.toLowerCase().startsWith('/identities/discord/callback')
    )
      throw fail(404, 'Use your Privy account.');
    next();
  });

  async function sync(req, res, login) {
    const body = fields(req.body, login ? ['previousPassword'] : ['linkToken']);
    const claims = await claimsFor(req, config);
    if (
      login &&
      body.previousPassword &&
      !(await consumeLimit(pool, 'privy-migration:' + claims.user_id, 15, 600))
    ) {
      throw fail(429, 'Too many migration attempts. Try again later.');
    }
    try {
      const user = await transaction(pool, async (db) => {
        await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [claims.user_id]);
        const found = await db.query('SELECT * FROM rails_users WHERE privy_did=$1 FOR UPDATE', [
          claims.user_id,
        ]);
        let row = found.rows[0];
        if (row && row.status !== 'active') throw fail(403, 'This Rails account is unavailable.');
        if (!login && (!row || row.id !== req.auth.userId))
          throw fail(403, 'Sign in to the same Rails account.');
        if (!login) await lockSession(db, req.auth);
        const accounts = await verifiedProfile(config.privy, claims.user_id);
        if (!row) {
          const verifiedEmail = accounts.find((a) => a.type === 'email')?.address;
          const email = verifiedEmail ? emailKey(verifiedEmail) : null;
          const legacy =
            email &&
            (await db.query('SELECT * FROM rails_users WHERE email=$1 FOR UPDATE', [email])).rows[0];
          if (legacy) {
            if (legacy.privy_did || legacy.status !== 'active')
              throw fail(409, 'This email already belongs to another Rails account.');
            if (!body.previousPassword)
              throw fail(409, 'Confirm your existing Rails password to migrate this account.');
            const savedRecovery = legacy.recovery_digest;
            const recovered =
              validToken(body.previousPassword) &&
              /^[a-f0-9]{64}$/.test(savedRecovery) &&
              timingSafeEqual(
                Buffer.from(digest(body.previousPassword), 'hex'),
                Buffer.from(savedRecovery, 'hex'),
              );
            if (!recovered && !(await matchesPassword(body.previousPassword, legacy.password_hash)))
              throw fail(403, 'Password confirmation failed.');
            row = (
              await db.query(
                'UPDATE rails_users SET privy_did=$2,password_hash=NULL,recovery_digest=NULL WHERE id=$1 RETURNING *',
                [legacy.id, claims.user_id],
              )
            ).rows[0];
            await db.query('UPDATE rails_sessions SET revoked_at=now() WHERE user_id=$1', [row.id]);
            await audit(db, req, row.id, 'account.migrated', row.id);
          } else {
            row = (
              await db.query(
                'INSERT INTO rails_users(id,email,privy_did) VALUES($1,$2,$3) RETURNING *',
                [randomUUID(), email, claims.user_id],
              )
            ).rows[0];
            await audit(db, req, row.id, 'account.created', row.id);
          }
        }
        if (body.linkToken !== undefined) {
          if (!validToken(body.linkToken)) throw fail(400, 'Invalid Discord linking code.');
          const grant = await db.query(
            'DELETE FROM rails_link_grants WHERE token_digest=$1 AND expires_at>now() RETURNING discord_user_id',
            [digest(body.linkToken)],
          );
          if (!grant.rowCount) throw fail(410, 'This Discord link has expired.');
          if (
            !accounts.some(
              (a) => a.type === 'discord_oauth' && a.subject === grant.rows[0].discord_user_id,
            )
          )
            throw fail(403, 'Use the Discord account that requested this link.');
        }
        if (login) {
          const sid = claims.session_id;
          const created = await db.query(
            `INSERT INTO rails_sessions(id,user_id,privy_sid,token_digest,expires_at)
            VALUES($1,$2,$3,$4,now()+interval '12 hours') ON CONFLICT(privy_sid) DO NOTHING RETURNING id`,
            [randomUUID(), row.id, sid, digest(newToken())],
          );
          if (created.rowCount) {
            await db.query(
              `UPDATE rails_sessions SET revoked_at=now() WHERE id IN
              (SELECT id FROM rails_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now()
               ORDER BY created_at DESC,id DESC OFFSET 10)`,
              [row.id],
            );
            await audit(db, req, row.id, 'session.created', created.rows[0].id);
          } else {
            const ok = await db.query(
              `SELECT id FROM rails_sessions WHERE user_id=$1 AND privy_sid=$2 AND revoked_at IS NULL
              AND expires_at>now() AND last_seen_at>now()-interval '1 hour' FOR UPDATE`,
              [row.id, sid],
            );
            if (!ok.rowCount) throw fail(401, 'Sign out of Privy and sign in again.');
          }
        }
        await mirrorAccounts(db, req, row, accounts);
        return publicUser(row);
      });
      res.json({ user });
    } catch (err) {
      if (err.code === '23505')
        throw fail(409, 'This identity or wallet already belongs to an account.');
      throw err;
    }
  }
  router.post('/auth/privy', (req, res) => sync(req, res, true));
  router.post('/identities/privy/sync', requireSession(deps), (req, res) => sync(req, res, false));
}
