import { randomUUID, timingSafeEqual } from 'node:crypto';
import { Router } from 'express';
import { consumeLimit } from './shared.js';
import {
  audit, digest, emailKey, fail, fields, hashPassword, issueSession, lockSession, matchesPassword,
  nameOf, newToken, passwordProof, publicUser, requireSession, reserveAttempt, setSession,
  transaction, validId, validToken,
} from './identity-security.js';
import { registerDiscordRoutes } from './identity-discord.js';
import { registerPrivy } from './privy.js';
import { accountMutationProof, registerProofRoute } from './privy-proof.js';
import { registerWalletRoutes } from './identity-wallet.js';
import { railsUsername } from './identity-resolution.js';

export { getSession, requireSession } from './identity-security.js';
export { issueDiscordLinkGrant } from './identity-discord.js';

export async function pruneIdentityEphemera(pool) {
  await transaction(pool, async client => {
    await client.query('DELETE FROM rails_oauth_states WHERE expires_at<=now()');
    await client.query('DELETE FROM rails_link_grants WHERE expires_at<=now()');
    await client.query('DELETE FROM rails_wallet_challenges WHERE expires_at<=now()');
    await client.query('DELETE FROM rails_wallet_action_proofs WHERE expires_at<=now()');
    await client.query('DELETE FROM rails_chatgpt_authorizations WHERE COALESCE(access_expires_at,code_expires_at,request_expires_at)<=now()');
    await client.query("DELETE FROM rails_sessions WHERE privy_sid IS NULL AND expires_at<now()-interval '30 days'");
  });
}

async function invalidateCredentials(client, userId) {
  await client.query('UPDATE rails_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',[userId]);
  await client.query('DELETE FROM rails_oauth_states WHERE user_id=$1',[userId]);
  await client.query('DELETE FROM rails_wallet_challenges WHERE user_id=$1',[userId]);
}

export function createIdentityRouter(deps) {
  const {pool,config} = deps;
  const session = requireSession(deps);
  const router = Router();
  registerPrivy(router,deps);
  registerProofRoute(router,deps);

  router.post('/auth/register', async (req,res) => {
    const body = fields(req.body,['email','password','displayName']);
    const email = emailKey(body.email);
    const name = nameOf(body.displayName ?? '');
    const passwordHash = await hashPassword(body.password);
    const recoveryCode = newToken();
    const result = await transaction(pool, async client => {
      const {rows} = await client.query(`INSERT INTO rails_users(id,email,display_name,password_hash,recovery_digest)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(email) DO NOTHING RETURNING id,email,display_name,status`,
        [randomUUID(),email,name,passwordHash,digest(recoveryCode)]);
      if (!rows[0]) throw fail(409,'This account cannot be registered.');
      await audit(client,req,rows[0].id,'account.created',rows[0].id);
      return {user:publicUser(rows[0]), token:await issueSession(client,req,config,rows[0].id)};
    });
    setSession(res,config,result.token);
    res.status(201).json({user:result.user,recoveryCode});
  });

  router.post('/auth/login', async (req,res) => {
    const body = fields(req.body,['email','password']);
    const {rows} = await pool.query("SELECT id,password_hash FROM rails_users WHERE email=$1 AND status='active'",[emailKey(body.email)]);
    const user = rows[0];
    if (user) await reserveAttempt(pool,req,user.id);
    if (!await matchesPassword(body.password,user?.password_hash)) {
      await audit(pool,req,user?.id || null,'auth.login_failed');
      throw fail(401,'Email or password was not accepted.');
    }
    const result = await transaction(pool, async client => {
      const fresh = await client.query(`SELECT id,email,display_name,username,status FROM rails_users
        WHERE id=$1 AND password_hash=$2 AND status='active' FOR UPDATE`,[user.id,user.password_hash]);
      if (!fresh.rowCount) throw fail(401,'Sign in again.');
      await client.query('UPDATE rails_users SET auth_attempts=GREATEST(0,auth_attempts-1) WHERE id=$1',[user.id]);
      await audit(client,req,user.id,'auth.login');
      return {user:publicUser(fresh.rows[0]),token:await issueSession(client,req,config,user.id)};
    });
    setSession(res,config,result.token);
    res.json({user:result.user});
  });

  router.post('/auth/recover', async (req,res) => {
    const body = fields(req.body,['email','recoveryCode','newPassword']);
    const email = emailKey(body.email);
    const oldCode = body.recoveryCode;
    if (!validToken(oldCode)) throw fail(403,'Recovery credential was not accepted.');
    const lookup = await pool.query("SELECT id,recovery_digest FROM rails_users WHERE email=$1 AND status='active'",[email]);
    const account = lookup.rows[0];
    if (account && !await consumeLimit(pool,'recovery:'+account.id,15,600)) {
      await audit(pool,req,account.id,'auth.recovery_rate_limited');
      throw fail(429,'Too many recovery attempts. Try again later.');
    }
    const previous = digest(oldCode);
    if (!account || !timingSafeEqual(Buffer.from(previous),Buffer.from(account.recovery_digest))) {
      await audit(pool,req,account?.id || null,'auth.recovery_failed');
      throw fail(403,'Recovery credential was not accepted.');
    }
    const passwordHash = await hashPassword(body.newPassword);
    const recoveryCode = newToken();
    const result = await transaction(pool, async client => {
      const {rows} = await client.query(`UPDATE rails_users SET password_hash=$1,recovery_digest=$2,
        auth_attempts=0,social_login_enabled=false,updated_at=now()
        WHERE id=$3 AND status='active' AND recovery_digest=$4 RETURNING id,email,display_name,username,status`,
        [passwordHash,digest(recoveryCode),account.id,previous]);
      if (!rows[0]) throw fail(403,'Recovery credential was not accepted.');
      await invalidateCredentials(client,account.id);
      await audit(client,req,account.id,'account.recovered',account.id);
      return {user:publicUser(rows[0]),token:await issueSession(client,req,config,account.id)};
    });
    setSession(res,config,result.token);
    res.json({user:result.user,recoveryCode});
  });

  router.post('/auth/password', session, async (req,res) => {
    const body = fields(req.body,['password','newPassword']);
    const proof = await passwordProof(pool,req,body.password);
    const passwordHash = await hashPassword(body.newPassword);
    const raw = await transaction(pool,async client => {
      await lockSession(client,req.auth,proof);
      await client.query('UPDATE rails_users SET password_hash=$2,updated_at=now() WHERE id=$1',[req.auth.userId,passwordHash]);
      await invalidateCredentials(client,req.auth.userId);
      await audit(client,req,req.auth.userId,'account.password_changed');
      return issueSession(client,req,config,req.auth.userId);
    });
    setSession(res,config,raw);
    res.sendStatus(204);
  });

  router.post('/auth/logout', session, async (req,res) => {
    await transaction(pool, async client => {
      await client.query('UPDATE rails_sessions SET revoked_at=now() WHERE id=$1 AND user_id=$2',[req.auth.sessionId,req.auth.userId]);
      await audit(client,req,req.auth.userId,'session.revoked',req.auth.sessionId);
    });
    setSession(res,config,null);
    res.sendStatus(204);
  });

  router.get('/auth/sessions', session, async (req,res) => {
    const {rows} = await pool.query(`SELECT id,id=$2 AS current,created_at AS "createdAt",last_seen_at AS "lastSeenAt",expires_at AS "expiresAt"
      FROM rails_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() AND last_seen_at>now()-interval '1 hour'
      ORDER BY created_at DESC`,[req.auth.userId,req.auth.sessionId]);
    res.json({sessions:rows});
  });

  router.delete('/auth/sessions/:id', session, async (req,res) => {
    if (!validId(req.params.id)) throw fail(404,'Session not found.');
    const proof = await accountMutationProof(req,deps);
    await transaction(pool, async client => {
      await lockSession(client,req.auth,proof);
      const result = await client.query('UPDATE rails_sessions SET revoked_at=now() WHERE user_id=$1 AND id=$2 AND revoked_at IS NULL',
        [req.auth.userId,req.params.id]);
      if (!result.rowCount) throw fail(404,'Session not found.');
      await audit(client,req,req.auth.userId,'session.revoked',req.params.id);
    });
    if (req.params.id.toLowerCase() === req.auth.sessionId) setSession(res,config,null);
    res.sendStatus(204);
  });

  router.get('/users/me', session, async (req,res) => {
    const {rows} = await pool.query("SELECT id,email,display_name,username,status FROM rails_users WHERE id=$1 AND status='active'",[req.auth.userId]);
    if (!rows[0]) throw fail(401,'Sign in again.');
    res.json({user:publicUser(rows[0])});
  });

  router.patch('/users/me', session, async (req,res) => {
    const body = fields(req.body,['displayName','username']);
    if (body.displayName === undefined && body.username === undefined) throw fail(400,'Enter a display name or username.');
    const name = body.displayName === undefined ? null : nameOf(body.displayName);
    const username = railsUsername(body.username);
    if (body.username !== undefined && !username) throw fail(400,'Use 3–24 letters, numbers or underscores, starting with a letter.');
    const user = await transaction(pool,async client => {
      await lockSession(client,req.auth);
      const {rows} = await client.query(`UPDATE rails_users SET display_name=COALESCE($2,display_name),
        username=COALESCE(username,$3::text),updated_at=now() WHERE id=$1 AND ($3::text IS NULL OR username IS NULL OR username=$3)
        RETURNING id,email,display_name,username,status`,[req.auth.userId,name,username]);
      if (!rows[0]) throw fail(409,'This Rails username is already set.');
      await audit(client,req,req.auth.userId,'account.profile_updated');
      return publicUser(rows[0]);
    }).catch(error => {
      if (error.code === '23505' && error.constraint === 'rails_users_username_key') throw fail(409,'This Rails username is taken.');
      throw error;
    });
    res.json({user});
  });

  router.delete('/users/me', session, async (req,res) => {
    const proof = await accountMutationProof(req,deps);
    await transaction(pool,async client => {
      await lockSession(client,req.auth,proof);
      await invalidateCredentials(client,req.auth.userId);
      await client.query("UPDATE rails_identities SET external_user_id=NULL,username=NULL,status='disabled' WHERE user_id=$1",[req.auth.userId]);
      await client.query('DELETE FROM rails_chatgpt_authorizations WHERE user_id=$1',[req.auth.userId]);
      await client.query("UPDATE rails_destinations SET is_default=false,status='disabled' WHERE user_id=$1",[req.auth.userId]);
      await client.query(`UPDATE rails_users SET email=NULL,password_hash=NULL,recovery_digest=NULL,display_name='',
        social_login_enabled=false,status='deleted',updated_at=now() WHERE id=$1`,[req.auth.userId]);
      await audit(client,req,req.auth.userId,'account.deleted',req.auth.userId);
    });
    setSession(res,config,null);
    res.sendStatus(204);
  });

  registerDiscordRoutes(router,deps);
  registerWalletRoutes(router,deps);
  return router;
}
