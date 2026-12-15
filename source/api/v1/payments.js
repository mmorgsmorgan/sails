import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import { isAddress, zeroAddress } from 'viem';
import { requireSession } from './identity.js';
import { railsUsername } from './identity-resolution.js';
import { accountBalance, checkInboundReceipt, inboundReceipts, saveInboundReceipt } from './account-money.js';
import { audit, transaction } from './shared.js';
import { atomicAmount, paymentError, paymentProviders, validAuthorization } from './payment-providers.js';
import { applyEvidence, authorize, cancel, createPayment, digest, expire, first, notify, owned, project, projectRequest, releasePrepared, reportSubmission } from './payment-engine.js';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const txHash = /^0x[\da-f]{64}$/i;
function fields(value, allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key))) throw paymentError(400, 'Invalid payment fields.');
}

function parseCommand(req, kind, config) {
  const body = req.body;
  fields(body, ['startId','recipientDiscordId','recipientUsername','recipientAddress','requestId','provider','amount']);
  const count = ['startId','recipientDiscordId','recipientUsername','recipientAddress','requestId'].filter(key => body[key] !== undefined).length;
  const withHandoffAddress = count===2 && body.startId !== undefined && body.recipientAddress !== undefined;
  if ((!withHandoffAddress && count !== 1) || (body.startId !== undefined && (typeof body.startId !== 'string' || !uuid.test(body.startId))) ||
      (body.requestId !== undefined && (kind !== 'send' || typeof body.requestId !== 'string' || !uuid.test(body.requestId))) ||
      (body.recipientUsername !== undefined && !railsUsername(body.recipientUsername)) ||
      (body.recipientAddress !== undefined && (kind !== 'send' || typeof body.recipientAddress !== 'string' ||
        !isAddress(body.recipientAddress) || body.recipientAddress.toLowerCase() === zeroAddress)) ||
      (body.recipientDiscordId !== undefined && (typeof body.recipientDiscordId !== 'string' ||
        !/^[1-9][0-9]{15,19}$/.test(body.recipientDiscordId) || BigInt(body.recipientDiscordId) > 18446744073709551615n))) {
    throw paymentError(400, 'Select one valid payment recipient.');
  }
  if (body.requestId) {
    if (body.provider !== undefined || body.amount !== undefined) throw paymentError(400, 'Accepted requests retain their original terms.');
    return { requestId: body.requestId.toLowerCase() };
  }
  const provider = body.provider ?? config.paymentProvider ?? 'mock';
  if (!['mock','arc-testnet'].includes(provider)) throw paymentError(400, 'Unknown payment provider.');
  let recipient;
  if (body.recipientDiscordId) recipient = { platform: 'discord', externalUserId: body.recipientDiscordId };
  if (body.recipientUsername) recipient = { username: railsUsername(body.recipientUsername) };
  if (body.recipientAddress) recipient = { address: body.recipientAddress.toLowerCase() };
  return { recipient, startId: body.startId?.toLowerCase(), provider, amount: atomicAmount(body.amount) };
}

function pagination(req) {
  const limit = req.query.limit ?? '25', offset = req.query.offset ?? '0';
  if (typeof limit !== 'string' || typeof offset !== 'string' || !/^[1-9][0-9]?$|^100$/.test(limit) ||
      !/^(?:0|[1-9][0-9]{0,5})$/.test(offset)) throw paymentError(400, 'Invalid pagination.');
  return [Number(limit),Number(offset)];
}

export function createPaymentRouter({ pool, config, rpcClient }) {
  const identityScope = {network:'arc-testnet', privy:config.privy};
  const router = Router(), providers = paymentProviders(config, rpcClient);
  const paths = ['/payment-intents','/transactions','/payment-requests','/wallet','/notifications'];
  router.use(paths, requireSession({ pool, config }));
  router.param('id', (req, res, next, id) => uuid.test(id) ? next() : next(paymentError(404, 'Payment not found.')));
  // Check revocation inside the committing transaction, including after a
  // potentially slow wallet preflight. Domain operations lock user rows first.
  const mutate = (req, fn) => transaction(pool, async db => {
    const result = await fn(db);
    const session = await first(db, `SELECT s.id FROM rails_sessions s JOIN rails_users u ON u.id=s.user_id
      WHERE s.id=$1 AND s.user_id=$2 AND u.status='active' AND s.revoked_at IS NULL
      AND s.expires_at>clock_timestamp() AND s.last_seen_at>clock_timestamp()-interval '1 hour' FOR SHARE OF s`,
      [req.auth.sessionId,req.auth.userId]);
    if (!session) throw paymentError(401, 'Sign in to Rails again.');
    return result;
  });
  const wrapped = fn => async (req, res, next) => {
    try { await fn(req, res); }
    catch (error) {
      if (error.reason && req.auth?.userId) {
        await transaction(pool, async db => {
          await db.query("INSERT INTO rails_payment_risk(actor_id,decision,reason_code) VALUES($1,'DENY',$2)", [req.auth.userId,error.reason]);
          await audit(db, req.auth.userId, 'payment.denied.' + error.reason, req.params.id ?? null, req.correlationId);
        });
      }
      next(error);
    }
  };
  router.get('/wallet/balance', wrapped(async (req,res) => {
    res.json({ balance: await accountBalance(pool,providers['arc-testnet'],req.auth.userId) });
  }));
  router.get('/wallet/receipts', wrapped(async (req,res) => {
    res.json({ receipts: await inboundReceipts(pool,req.auth.userId) });
  }));
  router.post('/wallet/receipts', wrapped(async (req,res) => {
    fields(req.body,['hash']);
    const { hash } = req.body;
    if (typeof hash !== 'string' || !txHash.test(hash)) throw paymentError(400,'Enter an Arc Testnet transaction hash.');
    const normalized = hash.toLowerCase(), user = req.auth.userId;
    const entries = await checkInboundReceipt(pool,providers['arc-testnet'],user,normalized);
    const receipts = await mutate(req, db => saveInboundReceipt(db,user,normalized,entries));
    res.json({ receipts });
  }));
  router.get('/notifications', wrapped(async (req,res) => {
    const { rows } = await pool.query(`SELECT id::text,kind,resource_id AS "resourceId",created_at AS "createdAt",read_at AS "readAt"
       FROM rails_notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 50`,[req.auth.userId]);
    res.json({ notifications:rows });
  }));
  router.post('/notifications/read', wrapped(async (req,res) => {
    fields(req.body,[]);
    await mutate(req, db => db.query('UPDATE rails_notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL',[req.auth.userId]));
    res.sendStatus(204);
  }));
  for (const [path, kind] of [['/payment-intents','send'],['/payment-requests','request']]) {
    router.post(path, wrapped(async (req, res) => {
      const key = req.get('Idempotency-Key');
      if (!key || !uuid.test(key)) throw paymentError(400, 'Supply a UUID Idempotency-Key.');
      const user = req.auth.userId, command = parseCommand(req, kind, config);
      const { row, created } = await mutate(req, db => createPayment(db, user, key.toLowerCase(), command, kind, config, req.correlationId, identityScope));
      res.status(created ? 201 : 200).json(kind === 'send' ? { intent: project(row,user,config.appOrigin) } : { request: projectRequest(row,user) });
    }));
  }
  router.get('/payment-requests', wrapped(async (req, res) => {
    const user = req.auth.userId;
    const rows = await pool.query(`SELECT * FROM rails_payment_requests WHERE requester_id=$1 OR target_id=$1
      ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`, [user,...pagination(req)]);
    res.json({ requests: rows.rows.map(row => projectRequest(row,user)) });
  }));
  router.post('/payment-requests/:id/decline', wrapped(async (req, res) => {
    fields(req.body ?? {}, []);
    const user = req.auth.userId;
    const row = await mutate(req, async db => {
      const item = await first(db, 'SELECT * FROM rails_payment_requests WHERE id=$1 AND target_id=$2 FOR UPDATE', [req.params.id,user]);
      if (!item) throw paymentError(404, 'Request unavailable.');
      if (item.status === 'DECLINED') return item;
      if (item.status !== 'OPEN' || new Date(item.expires_at) <= new Date()) throw paymentError(409, 'This request has closed.');
      await audit(db, user, 'payment_request.declined', item.id, req.correlationId);
      await notify(db,item.requester_id,'request.declined',item.id);
      return first(db, "UPDATE rails_payment_requests SET status='DECLINED' WHERE id=$1 RETURNING *", [item.id]);
    });
    res.json({ request: projectRequest(row,user) });
  }));
  router.get('/transactions', wrapped(async (req, res) => {
    const user = req.auth.userId;
    const rows = await pool.query(`SELECT * FROM rails_payments WHERE sender_id=$1 OR recipient_id=$1
      ORDER BY created_at DESC,id DESC LIMIT $2 OFFSET $3`, [user,...pagination(req)]);
    res.json({ transactions: rows.rows.map(row => project(row,user,config.appOrigin)) });
  }));
  for (const [path, field] of [['/payment-intents/:id','intent'], ['/transactions/:id','transaction']]) {
    router.get(path, wrapped(async (req, res) => {
      const user = req.auth.userId;
      const row = await transaction(pool, db => owned(db,user,req.params.id,req.correlationId,false));
      res.json({ [field]: project(row,user,config.appOrigin) });
    }));
  }
  router.get('/payment-intents/:id/estimate', wrapped(async (req, res) => {
    const row = await transaction(pool, db => owned(db,req.auth.userId,req.params.id,req.correlationId));
    if (row.status !== 'AWAITING_AUTHORIZATION') throw paymentError(409, 'The fee estimate is available during review.');
    if (row.provider === 'arc-testnet' && config.paymentProvider !== 'arc-testnet') throw paymentError(503, 'Testnet is paused.');
    const estimate = await providers[row.provider].prepareAuthorization(row);
    res.json({ estimatedNetworkFeeWei: estimate.gasFee ?? '0', feeCurrency:'USDC', feeDecimals:18 });
  }));
  router.post('/payment-intents/:id/authorize', wrapped(async (req, res) => {
    fields(req.body, ['signature']);
    const user = req.auth.userId, id = req.params.id, { signature } = req.body;
    const before = await transaction(pool, db => owned(db,user,id,req.correlationId));
    if (before.authorized_at && typeof signature === 'string' && before.authorization_digest === digest(signature)) {
      return res.json({ intent: project(before,user,config.appOrigin) });
    }
    if (before.status !== 'AWAITING_AUTHORIZATION') throw paymentError(409, 'This intent cannot be authorized.');
    if (before.provider === 'arc-testnet' && config.paymentProvider !== 'arc-testnet') throw paymentError(503, 'New testnet authorizations are paused.');
    const failures = await first(pool, `SELECT count(*) AS n FROM rails_payment_risk WHERE actor_id=$1
      AND reason_code='wallet_signature' AND created_at>now()-interval '10 minutes'`, [user]);
    if (BigInt(failures.n) >= 5n) throw paymentError(429, 'Wallet authorization is temporarily rate limited.');
    if (!await validAuthorization(before, config.appOrigin, signature)) throw paymentError(403, 'Wallet signature could not be verified.', 'wallet_signature');
    const preparation = await providers[before.provider].prepareAuthorization(before);
    const row = await mutate(req, db => authorize(db,user,id,signature,preparation,req.correlationId,identityScope));
    res.json({ intent: project(row,user,config.appOrigin) });
  }));
  router.post('/payment-intents/:id/prepare', wrapped(async (req,res) => {
    fields(req.body ?? {},[]);
    if (config.paymentProvider !== 'arc-testnet') throw paymentError(503,'Arc Testnet is disabled.');
    const user = req.auth.userId, id = req.params.id;
    const before = await transaction(pool,db => owned(db,user,id,req.correlationId));
    if (before.provider !== 'arc-testnet' || before.status !== 'AUTHORIZED') throw paymentError(409,'This payment is unavailable for broadcast.');
    const prepared = await providers['arc-testnet'].prepareAuthorization(before);
    const row = await mutate(req,db => releasePrepared(db,user,id,prepared,req.correlationId,identityScope));
    res.json({intent:project(row,user,config.appOrigin)});
  }));
  router.post('/payment-intents/:id/cancel', wrapped(async (req, res) => {
    fields(req.body ?? {}, []);
    const user = req.auth.userId;
    const row = await mutate(req, db => cancel(db,user,req.params.id,req.correlationId));
    res.json({ intent: project(row,user,config.appOrigin) });
  }));
  router.post('/payment-intents/:id/submission', wrapped(async (req, res) => {
    fields(req.body ?? {}, ['transactionHash']);
    const hash = req.body?.transactionHash, user = req.auth.userId;
    if (hash !== undefined && (typeof hash !== 'string' || !txHash.test(hash))) throw paymentError(400, 'Invalid transaction hash.');
    const row = await mutate(req, db => reportSubmission(db,user,req.params.id,hash?.toLowerCase(),req.correlationId,providers.mock,identityScope));
    res.status(row.provider === 'mock' || row.status === 'SETTLED' ? 200 : 202).json({ intent: project(row,user,config.appOrigin) });
  }));
  return router;
}

async function reconcileIntent(pool, provider, row, lease) {
  const correlation = randomUUID();
  const submitted = await pool.query(`SELECT tx_hash FROM rails_payment_submissions WHERE payment_id=$1 AND status='reported'
    ORDER BY created_at`, [row.id]);
  const hashes = new Set(submitted.rows.map(s => s.tx_hash));
  if (row.reference) hashes.add(row.reference);
  let cursor = null, backlog = false;
  const inspect = async hash => {
    const evidence = await provider.inspect(row,hash);
    await transaction(pool, db => applyEvidence(db,row.id,hash,evidence,correlation,lease));
  };
  // A provider can support receipt lookups while its log index is behind.
  // Reported hashes are checked before the separate discovery request.
  for (const hash of hashes) await inspect(hash);
  if (!row.reference || ['SETTLED','REORG_DETECTED','RECONCILIATION_REQUIRED'].includes(row.status)) {
    const found = await provider.discover(row);
    for (const hash of found.hashes) if (!hashes.has(hash)) await inspect(hash);
    cursor = found.cursor;
    backlog = Boolean(cursor && !found.caughtUp);
    if (found.consumed) await transaction(pool, db => applyEvidence(db,row.id,null,{outcome:'nonce_consumed'},correlation,lease));
  }
  // A reorganization can rewind the cursor while this batch is running.
  await pool.query(`UPDATE rails_payments SET scan_cursor=CASE WHEN scan_cursor IS NOT DISTINCT FROM $4::bigint
      THEN GREATEST(scan_cursor,$3) ELSE scan_cursor END,reconciliation_token=NULL,
    next_check_at=now()+CASE WHEN status IN ('SETTLED','FAILED') AND NOT $5 THEN interval '5 minutes' ELSE interval '10 seconds' END
    WHERE id=$1 AND reconciliation_token=$2`, [row.id,lease,cursor,row.scan_cursor,backlog]);
}

export async function reconcilePayments({ pool, config, rpcClient }) {
  const lease = randomUUID(), providers = paymentProviders(config,rpcClient);
  await transaction(pool, async db => {
    const stale = await db.query(`SELECT * FROM rails_payments WHERE NOT expiry_recorded AND expires_at<=now()
      ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED`);
    for (const row of stale.rows) await expire(db,row,lease);
    await db.query(`UPDATE rails_payment_requests SET status='EXPIRED' WHERE id IN
      (SELECT id FROM rails_payment_requests WHERE status='OPEN' AND expires_at<=now() LIMIT 100 FOR UPDATE SKIP LOCKED)`);
  });
  const due = await pool.query(`WITH candidates AS (SELECT p.id FROM rails_payments p
    WHERE provider='arc-testnet' AND authorized_at IS NOT NULL AND next_check_at<=now() AND
    (p.expires_at>now()-interval '1 day' OR p.status IN ('SUBMITTED','PROCESSING','REORG_DETECTED','RECONCILIATION_REQUIRED')
      OR p.settled_at>now()-interval '1 day' OR EXISTS (SELECT 1 FROM rails_payment_submissions s WHERE s.payment_id=p.id
        AND s.status='reported' AND s.created_at>now()-interval '1 day'))
    ORDER BY next_check_at LIMIT 8 FOR UPDATE SKIP LOCKED)
    UPDATE rails_payments p SET next_check_at=now()+interval '2 minutes',reconciliation_token=$1 FROM candidates c
    WHERE p.id=c.id RETURNING p.*`, [lease]);
  const results = await Promise.allSettled(due.rows.map(async row => {
    try { await reconcileIntent(pool,providers['arc-testnet'],row,lease); }
    catch (error) {
      // RPC timeouts are observations, never evidence of a failed transfer.
      await pool.query(`UPDATE rails_payments SET reconciliation_token=NULL,next_check_at=now()+interval '30 seconds'
        WHERE id=$1 AND reconciliation_token=$2`, [row.id,lease]);
      throw error;
    }
  }));
  return { checked: results.length, unavailable: results.filter(r => r.status === 'rejected').length };
}
