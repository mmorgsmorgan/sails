import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { claimsFor } from './privy-service.js';
import { promisify } from 'node:util';
import { audit as recordAudit, httpError as fail, transaction } from './shared.js';

export { fail, transaction };

const derive = promisify(scrypt);
const parameters = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
const dummyHash = '00'.repeat(16) + '.' + '00'.repeat(64);
let busy = 0;

export const newToken = () => randomBytes(32).toString('base64url');
export const digest = raw => createHash('sha256').update(raw).digest('hex');
export const validToken = token => typeof token === 'string' && /^[\w-]{43}$/.test(token);
export const validId = id => typeof id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

export function fields(body, allowed) {
  if (!body || typeof body !== 'object' || Array.isArray(body) ||
      Object.keys(body).some(key => !allowed.includes(key))) throw fail(400, 'Unexpected request fields.');
  return body;
}

export function emailKey(value) {
  if (typeof value !== 'string') throw fail(400, 'A valid email is required.');
  const email = value.trim().toLowerCase();
  if (email.length > 254 || /\p{Cc}/u.test(email) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw fail(400, 'A valid email is required.');
  }
  return email;
}

export function nameOf(value) {
  if (typeof value !== 'string' || value.length > 80 || /[\p{Cc}\p{Cf}]/u.test(value)) {
    throw fail(400, 'Display name must be at most 80 characters without control characters.');
  }
  return value.trim();
}

function checkNewPassword(password) {
  if (typeof password !== 'string' || [...password].length < 15 || [...password].length > 128) {
    throw fail(400, 'Use a password between 15 and 128 characters.');
  }
}

async function calculate(password, salt) {
  if (busy >= 6) throw fail(429, 'Too many authentication attempts. Try again shortly.');
  busy++;
  try {
    return await derive(password, Buffer.from(salt, 'hex'), 64, parameters);
  } finally {
    busy--;
  }
}

export async function hashPassword(password) {
  checkNewPassword(password);
  const salt = randomBytes(16).toString('hex');
  return salt + '.' + (await calculate(password, salt)).toString('hex');
}

export async function matchesPassword(password, stored) {
  if (typeof password !== 'string' || Buffer.byteLength(password) > 512) return false;
  const [salt, key] = (stored || dummyHash).split('.');
  const derived = await calculate(password, salt);
  return timingSafeEqual(Buffer.from(key, 'hex'), derived) && Boolean(stored);
}

export function cookieName(config, purpose = 'session') {
  return (new URL(config.appOrigin).protocol === 'https:' ? '__Host-' : '') + 'rails_' + purpose;
}

export function readCookie(req, name) {
  const parts = (req.headers.cookie || '').split(';').map(s => s.trim()).filter(s => s.startsWith(name + '='));
  if (parts.length !== 1) return null;
  const token = parts[0].slice(name.length + 1);
  return validToken(token) ? token : null;
}

export function writeCookie(res, config, value, purpose, maxAge) {
  const opts = { httpOnly: true, secure: new URL(config.appOrigin).protocol === 'https:', sameSite: 'lax', path: '/' };
  const name = cookieName(config, purpose);
  if (value === null) res.clearCookie(name, opts);
  else res.cookie(name, value, { ...opts, maxAge });
}

export const publicUser = r => ({
  id: r.id, email: r.email, displayName: r.display_name, username: r.username ?? null, status: r.status,
});

export function audit(client, req, actorId, action, resourceId = null) {
  return recordAudit(client, actorId, action, resourceId, req.correlationId || null);
}

// Reserve attempts atomically across API replicas before any expensive verification.
// Unknown email addresses use the same password derivation and the global IP limiter.
export async function reserveAttempt(pool, req, userId) {
  const result = await pool.query(`UPDATE rails_users SET
      auth_attempts = CASE WHEN auth_window <= now()-interval '10 minutes' THEN 1 ELSE auth_attempts+1 END,
      auth_window = CASE WHEN auth_window <= now()-interval '10 minutes' THEN now() ELSE auth_window END
    WHERE id=$1 AND (auth_window <= now()-interval '10 minutes' OR auth_attempts < 15) RETURNING id`, [userId]);
  if (!result.rowCount) {
    await audit(pool, req, userId, 'auth.rate_limited');
    throw fail(429, 'Too many attempts. Try again later.');
  }
}

export async function getSession(pool, req, config) {
  if (config?.authMode==='privy') {
    const claims=await claimsFor(req,config);
    const { rows }=await pool.query(`UPDATE rails_sessions s SET last_seen_at=now() FROM rails_users u
      WHERE u.id=s.user_id AND u.privy_did=$1 AND s.privy_sid=$2 AND u.status='active'
      AND s.revoked_at IS NULL AND s.expires_at>now() AND s.last_seen_at>now()-interval '1 hour'
      RETURNING s.id AS "sessionId",u.id AS "userId",u.embedded_address AS "embeddedAddress"`,[claims.user_id,claims.session_id]);
    return rows[0] || null;
  }
  const raw = config ? readCookie(req, cookieName(config)) :
    readCookie(req, '__Host-rails_session') || readCookie(req, 'rails_session');
  if (!raw) return null;
  const { rows } = await pool.query(`UPDATE rails_sessions s SET last_seen_at = now()
    FROM rails_users u WHERE u.id=s.user_id AND u.status='active' AND s.token_digest=$1
    AND s.revoked_at IS NULL AND s.expires_at>now() AND s.last_seen_at>now()-interval '1 hour'
    RETURNING s.id AS "sessionId",s.user_id AS "userId"`, [digest(raw)]);
  return rows[0] || null;
}

export function requireSession({ pool, config }) {
  return async (req, _res, next) => {
    req.auth = await getSession(pool, req, config);
    if (!req.auth) throw fail(401, 'Sign in to Rails.');
    next();
  };
}

// Serialize security-sensitive user mutations and session/recovery changes.
export async function lockSession(client, auth, expectedHash) {
  const { rows } = await client.query(`SELECT u.id,u.email,u.status,u.display_name,u.password_hash,u.identity_version
    FROM rails_users u JOIN rails_sessions s ON u.id=s.user_id
    WHERE u.id=$1 AND s.id=$2 AND u.status='active' AND s.revoked_at IS NULL
      AND s.expires_at>now() AND s.last_seen_at>now()-interval '1 hour' FOR UPDATE OF u,s`,
    [auth.userId, auth.sessionId]);
  if (!rows[0] || (expectedHash !== undefined && rows[0].password_hash !== expectedHash)) throw fail(401, 'Sign in again.');
  return rows[0];
}

export async function passwordProof(pool, req, password) {
  await reserveAttempt(pool, req, req.auth.userId);
  const { rows } = await pool.query("SELECT password_hash FROM rails_users WHERE id=$1 AND status='active'", [req.auth.userId]);
  const stored = rows[0]?.password_hash;
  if (!await matchesPassword(password, stored)) {
    await audit(pool, req, req.auth.userId, 'auth.reauthentication_failed');
    throw fail(403, 'Password confirmation failed.');
  }
  await pool.query('UPDATE rails_users SET auth_attempts=GREATEST(0,auth_attempts-1) WHERE id=$1',[req.auth.userId]);
  return stored;
}

export async function issueSession(client, req, config, userId) {
  const existing = readCookie(req, cookieName(config));
  if (existing) await client.query('UPDATE rails_sessions SET revoked_at=now() WHERE token_digest=$1 AND revoked_at IS NULL', [digest(existing)]);
  const raw = newToken();
  const id = randomUUID();
  await client.query(`INSERT INTO rails_sessions(id,user_id,token_digest,expires_at)
    VALUES($1,$2,$3,now()+interval '12 hours')`, [id, userId, digest(raw)]);
  await client.query(`UPDATE rails_sessions SET revoked_at=now() WHERE id IN (
    SELECT id FROM rails_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now()
    ORDER BY created_at DESC,id DESC OFFSET 10)`, [userId]);
  await audit(client, req, userId, 'session.created', id);
  return raw;
}

export const setSession = (res, config, raw) => writeCookie(res, config, raw, 'session', 12 * 3600 * 1000);
