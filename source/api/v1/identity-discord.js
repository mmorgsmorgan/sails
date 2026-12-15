import { createHash, randomUUID } from 'node:crypto';
import {
  audit, cookieName, digest, fail, fields, getSession, issueSession, lockSession, newToken,
  passwordProof, readCookie, requireSession, setSession, transaction, validId, validToken, writeCookie,
} from './identity-security.js';

const authorizeEndpoint = 'https://discord.com/oauth2/authorize';
const tokenEndpoint = 'https://discord.com/api/v10/oauth2/token';
const userEndpoint = 'https://discord.com/api/v10/users/@me';
const lifetime = 10 * 60 * 1000;

export function validDiscordId(id) {
  return typeof id === 'string' && /^[1-9]\d{0,19}$/.test(id) && BigInt(id) <= 18446744073709551615n;
}

export async function issueDiscordLinkGrant(client, discordUserId) {
  if (!validDiscordId(discordUserId)) throw fail(400, 'Invalid Discord user.');
  const raw = newToken();
  await client.query(`INSERT INTO rails_link_grants(token_digest,discord_user_id,expires_at)
    VALUES($1,$2,now()+interval '10 minutes')`, [digest(raw), discordUserId]);
  return raw;
}

function checkDiscordConfig(config) {
  if (!validDiscordId(config.discordClientId) || !config.discordClientSecret || !config.discordRedirectUri) {
    throw fail(503, 'Discord sign-in is unavailable.');
  }
  let uri;
  try { uri = new URL(config.discordRedirectUri); } catch { throw fail(503, 'Discord callback is misconfigured.'); }
  const local = ['localhost','127.0.0.1','[::1]'].includes(uri.hostname);
  if (uri.href !== config.discordRedirectUri || uri.username || uri.password || uri.hash || uri.search ||
      uri.pathname !== '/api/v1/identities/discord/callback' || !(uri.protocol === 'https:' || (local && uri.protocol === 'http:'))) {
    throw fail(503, 'Discord callback is misconfigured.');
  }
}

async function startOauth({pool,config}, req, res, purpose) {
  checkDiscordConfig(config);
  const body = fields(req.body || {}, purpose === 'link' ? ['password','linkToken'] : []);
  const proof = purpose === 'link' ? await passwordProof(pool, req, body.password) : null;
  const state = newToken();
  const verifier = newToken();
  await transaction(pool, async client => {
    let expected = null;
    let version = null;
    if (purpose === 'link') {
      const account = await lockSession(client, req.auth, proof);
      version = account.identity_version;
      if (body.linkToken !== undefined) {
        if (!validToken(body.linkToken)) throw fail(400, 'Invalid Discord linking code.');
        const { rows } = await client.query(
          'DELETE FROM rails_link_grants WHERE token_digest=$1 AND expires_at>now() RETURNING discord_user_id', [digest(body.linkToken)]);
        if (!rows[0]) throw fail(410, 'Discord linking code has expired or was already used.');
        expected = rows[0].discord_user_id;
      }
    }
    await client.query(`INSERT INTO rails_oauth_states
      (state_digest,verifier_digest,purpose,session_id,user_id,expected_external_id,link_version,expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,now()+interval '10 minutes')`,
      [digest(state), digest(verifier), purpose, purpose === 'link' ? req.auth.sessionId : null,
        purpose === 'link' ? req.auth.userId : null, expected, version]);
  });
  const url = new URL(authorizeEndpoint);
  url.search = new URLSearchParams({ client_id: config.discordClientId, redirect_uri: config.discordRedirectUri,
    response_type: 'code', scope: 'identify', state, code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url') }).toString();
  writeCookie(res, config, verifier, 'oauth', lifetime);
  res.json({ url: url.href });
}

async function discordProfile(config, code, verifier) {
  const fetchImpl = config.fetchImpl || fetch;
  let access;
  let user;
  try {
    const response = await fetchImpl(tokenEndpoint, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(6000),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: 'Basic ' + Buffer.from(config.discordClientId + ':' + config.discordClientSecret).toString('base64') },
      body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: config.discordRedirectUri, code_verifier: verifier }),
    });
    if (!response.ok) throw new Error();
    access = await response.json();
    if (typeof access.access_token !== 'string' || access.access_token.length < 1 || access.token_type?.toLowerCase() !== 'bearer' ||
        (access.scope && !String(access.scope).split(' ').includes('identify'))) throw new Error();
    const profile = await fetchImpl(userEndpoint, { redirect: 'error', signal: AbortSignal.timeout(6000),
      headers: { Authorization: 'Bearer ' + access.access_token } });
    if (!profile.ok) throw new Error();
    user = await profile.json();
  } catch {
    throw fail(502, 'Discord could not confirm this account. Start the connection again.');
  }
  if (!validDiscordId(user?.id) || user.bot || user.system) throw fail(403, 'A Discord user account is required.');
  return { id: user.id, username: typeof user.username === 'string' ? user.username.slice(0,80) : null };
}

async function attach(client, req, state, profile) {
  const account = await lockSession(client, {userId: state.user_id, sessionId: state.session_id});
  if (account.identity_version !== state.link_version) throw fail(409, 'The connection changed. Start linking again.');
  if (state.expected_external_id && state.expected_external_id !== profile.id) throw fail(403, 'Use the Discord account that requested the link.');
  const existing = await client.query(`SELECT id,external_user_id,status FROM rails_identities
    WHERE user_id=$1 AND platform='discord' AND external_user_id IS NOT NULL FOR UPDATE`, [state.user_id]);
  let id = existing.rows[0]?.id;
  if (id) {
    if (existing.rows[0].status !== 'active' || existing.rows[0].external_user_id !== profile.id) {
      throw fail(409, 'This account already has a Discord connection.');
    }
    await client.query('UPDATE rails_identities SET username=$1,verified_at=now() WHERE id=$2', [profile.username,id]);
  } else {
    id = randomUUID();
    const result = await client.query(`INSERT INTO rails_identities (id,user_id,platform,external_user_id,username)
      VALUES ($1,$2,'discord',$3,$4) ON CONFLICT (platform,external_user_id) DO NOTHING RETURNING id`,
      [id,state.user_id,profile.id,profile.username]);
    if (!result.rowCount) throw fail(409, 'This Discord account cannot be linked.');
  }
  await client.query('UPDATE rails_users SET social_login_enabled=true,identity_version=identity_version+1 WHERE id=$1',[state.user_id]);
  await audit(client, req, state.user_id, 'identity.linked', id);
}

export function registerDiscordRoutes(router, deps) {
  const { pool, config } = deps;
  const session = requireSession(deps);
  router.post('/identities/discord/connect', session, (req,res) => startOauth(deps,req,res,'link'));
  router.post('/auth/discord', (req,res) => startOauth(deps,req,res,'login'));

  router.get('/identities/discord/callback', async (req,res) => {
    checkDiscordConfig(config);
    const verifier = readCookie(req, cookieName(config, 'oauth'));
    const stateToken = req.query.state;
    if (!verifier || !validToken(stateToken)) throw fail(400, 'Invalid Discord sign-in state.');
    const auth = await getSession(pool, req, config);
    // Consume in a committed query before contacting Discord. Each code is exchanged once.
    const result = await pool.query(`DELETE FROM rails_oauth_states
      WHERE state_digest=$1 AND verifier_digest=$2 AND expires_at>now() AND (purpose='login' OR session_id=$3)
      RETURNING purpose,user_id,session_id,expected_external_id,link_version`, [digest(stateToken),digest(verifier),auth?.sessionId || null]);
    const state = result.rows[0];
    if (!state) throw fail(400, 'Discord sign-in expired or belongs to another session.');
    writeCookie(res, config, null, 'oauth');
    if (req.query.error || typeof req.query.code !== 'string' || !req.query.code || req.query.code.length > 2048) {
      throw fail(400, 'Discord sign-in was not completed.');
    }
    let raw = null;
    try {
      const profile = await discordProfile(config, req.query.code, verifier);
      raw = await transaction(pool, async client => {
        if (state.purpose === 'link') {
          await attach(client, req, state, profile);
          return null;
        }
        const found = await client.query(`SELECT u.id FROM rails_users u JOIN rails_identities i ON i.user_id=u.id
          WHERE i.platform='discord' AND i.external_user_id=$1 AND i.status='active' AND u.status='active' AND u.social_login_enabled
          FOR UPDATE OF u,i`, [profile.id]);
        if (!found.rows[0]) throw fail(403, 'Sign in with your Rails password and link Discord first.');
        return issueSession(client, req, config, found.rows[0].id);
      });
    } catch (err) {
      await audit(pool, req, state.user_id, 'identity.oauth_failed');
      throw err;
    }
    if (raw) setSession(res, config, raw);
    res.redirect(303, new URL('/dashboard',config.appOrigin).href);
  });

  router.get('/identities', session, async (req,res) => {
    const { rows } = await pool.query(`SELECT id,platform,source,external_user_id AS "externalUserId",username,status,verified_at AS "verifiedAt"
      FROM rails_identities WHERE user_id=$1 AND external_user_id IS NOT NULL ORDER BY verified_at DESC`, [req.auth.userId]);
    res.json({ identities: rows });
  });

  router.delete('/identities/:id', session, async (req,res) => {
    if (!validId(req.params.id)) throw fail(404, 'Connection not found.');
    const proof = await passwordProof(pool,req,fields(req.body,['password']).password);
    await transaction(pool, async client => {
      await lockSession(client,req.auth,proof);
      const result = await client.query(`UPDATE rails_identities SET external_user_id=NULL,username=NULL,status='disabled'
        WHERE user_id=$1 AND id=$2 AND status='active' RETURNING id`, [req.auth.userId,req.params.id]);
      if (!result.rowCount) throw fail(404, 'Connection not found.');
      await client.query('UPDATE rails_users SET identity_version=identity_version+1 WHERE id=$1',[req.auth.userId]);
      await client.query("DELETE FROM rails_oauth_states WHERE user_id=$1 AND purpose='link'", [req.auth.userId]);
      await client.query('UPDATE rails_sessions SET revoked_at=now() WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL', [req.auth.userId,req.auth.sessionId]);
      await audit(client,req,req.auth.userId,'identity.unlinked',req.params.id);
    });
    res.sendStatus(204);
  });
}
