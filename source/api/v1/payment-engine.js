import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { ARC_CHAIN_ID, ARC_USDC, authorizationMessage, displayAmount, paymentError, preparedTransaction } from './payment-providers.js';
import { audit } from './shared.js';
import { lockVerifiedParticipants, resolveVerifiedUserId } from './identity-resolution.js';

export const first = async (db, sql, params) => (await db.query(sql, params)).rows[0];
export const digest = value => createHash('sha256').update(value).digest('hex');
const absent = () => paymentError(404, 'This payment or verified recipient is unavailable.');

export async function notify(db, user, kind, resource) {
  if (user) await db.query(`INSERT INTO rails_notifications(user_id,kind,resource_id) VALUES($1,$2,$3)
    ON CONFLICT(user_id,kind,resource_id) DO NOTHING`, [user,kind,resource]);
}

async function setStatus(db, intent, status, actor, correlation) {
  if (intent.status === status) return intent;
  const result = await first(db, `UPDATE rails_payments SET status=$2,updated_at=now(),
    submitted_at=CASE WHEN $2='SUBMITTED' THEN COALESCE(submitted_at,now()) ELSE submitted_at END,
    settled_at=CASE WHEN $2='SETTLED' THEN now() ELSE settled_at END WHERE id=$1
    AND NOT (provider='mock' AND $2='SUBMITTED' AND expires_at<=clock_timestamp()) RETURNING *`, [intent.id, status]);
  if (!result) throw paymentError(409, 'This simulation has expired.');
  await audit(db, actor, 'payment.' + status.toLowerCase(), intent.id, correlation);
  if (['SETTLED','FAILED','REORG_DETECTED'].includes(status)) {
    const kind = 'payment.' + status.toLowerCase();
    await notify(db,result.sender_id,kind,result.id);
    await notify(db,result.recipient_id,kind,result.id);
  }
  return result;
}

export async function expire(db, row, correlation) {
  if (!row || row.expiry_recorded || new Date(row.expires_at) > new Date()) return row;
  const updated = await first(db, 'UPDATE rails_payments SET expiry_recorded=true WHERE id=$1 RETURNING *', [row.id]);
  return ['AWAITING_AUTHORIZATION','AUTHORIZED','REQUIRES_REVIEW'].includes(row.status)
    ? setStatus(db, updated, 'EXPIRED', null, correlation) : updated;
}

export async function owned(db, user, id, correlation, senderOnly = true) {
  const row = await first(db, `SELECT * FROM rails_payments WHERE id=$1
    AND (sender_id=$2 OR (NOT $3::boolean AND recipient_id=$2)) FOR UPDATE`, [id, user, senderOnly]);
  if (!row) throw absent();
  return expire(db, row, correlation);
}

export function project(intent, actor, origin) {
  const sender = intent.sender_id === actor;
  const expired = new Date(intent.expires_at) <= new Date() && ['AWAITING_AUTHORIZATION','AUTHORIZED','REQUIRES_REVIEW'].includes(intent.status);
  const status = expired ? 'EXPIRED' : intent.status;
  const canBroadcast = sender && intent.provider === 'arc-testnet' && status === 'AUTHORIZED';
  return { id: intent.id, status, provider: intent.provider, simulation: intent.provider === 'mock',
    currency: 'USDC', network: intent.provider === 'mock' ? 'simulation' : 'arc-testnet', chainId: ARC_CHAIN_ID,
    assetReference: ARC_USDC, amount: displayAmount(intent.amount_atomic), amountAtomic: String(intent.amount_atomic),
    feeAtomic: '0', totalAmountAtomic: String(intent.amount_atomic), estimatedNetworkFeeWei: intent.estimated_network_fee_wei,
    senderAddress: intent.sender_address, recipientAddress: intent.recipient_address,
    recipientDiscordId: intent.recipient_discord_id, senderDiscordId: intent.sender_discord_id,
    senderUsername: intent.sender_username, recipientUsername: intent.recipient_username,
    source: intent.source_origin, recipientKind: intent.recipient_kind,
    direction: sender ? 'sent' : 'received', expiresAt: intent.expires_at, createdAt: intent.created_at,
    authorizedAt: intent.authorized_at, settledAt: intent.status === 'SETTLED' ? intent.settled_at : null,
    authorizationMessage: sender && status === 'AWAITING_AUTHORIZATION' ? authorizationMessage(intent, origin) : null,
    transaction: canBroadcast ? preparedTransaction(intent) : null,
    transactionNonceBinding: canBroadcast ? intent.challenge_nonce : null,
    transactionHash: intent.provider === 'arc-testnet' ? intent.reference : null, reference: intent.reference,
  };
}

export function projectRequest(row, actor) {
  return { id: row.id, amount: displayAmount(row.amount_atomic), currency: 'USDC', provider: row.provider,
    status: row.status === 'OPEN' && new Date(row.expires_at) <= new Date() ? 'EXPIRED' : row.status,
    requesterDiscordId: row.requester_discord_id, targetDiscordId: row.target_discord_id,
    requesterUsername: row.requester_username, targetUsername: row.target_username, source: row.source_origin,
    direction: row.requester_id === actor ? 'sent' : 'received', expiresAt: row.expires_at, createdAt: row.created_at };
}

async function unpaused(db) {
  const control = await first(db, 'SELECT paused FROM rails_controls WHERE singleton=true FOR SHARE');
  if (control?.paused !== false) throw paymentError(503, 'New payment activity is paused.', 'payments_paused');
}

async function requireParticipants(db, senderId, recipientId, selector, identityScope) {
  const participants = await lockVerifiedParticipants(db, senderId, recipientId, {
    ...identityScope, platform: selector.kind === 'discord' || selector.source === 'discord' ? 'discord' : undefined, address: selector.address,
  });
  if (!participants) throw absent();
  return participants;
}

async function checkCurrentTerms(db, row, identityScope) {
  const {sender,recipient} = await requireParticipants(db,row.sender_id,row.recipient_id,{
    kind: row.recipient_kind, source: row.source_origin,
    address: row.recipient_kind === 'wallet' ? row.recipient_address : undefined,
  },identityScope);
  if (sender.identityId !== row.sender_identity_id || recipient.identityId !== row.recipient_identity_id ||
      sender.externalUserId !== row.sender_discord_id || recipient.externalUserId !== row.recipient_discord_id ||
      sender.destinationId !== row.sender_destination_id || recipient.destinationId !== row.recipient_destination_id ||
      sender.address !== row.sender_address || recipient.address !== row.recipient_address ||
      (row.recipient_kind === 'username' && recipient.username !== row.recipient_username)) {
    throw paymentError(409, 'A payment destination or identity changed. Create a new intent.', 'destination_changed');
  }
}

async function resolve(db, command, actor, kind) {
  if (command.startId) {
    const row = await first(db, 'SELECT * FROM rails_social_starts WHERE id=$1 AND actor_id=$2 AND kind=$3 AND expires_at>now() FOR UPDATE',
      [command.startId,actor,kind]);
    if (!row) throw absent();
    if (Boolean(row.target_id) === Boolean(command.recipient)) {
      throw paymentError(400, row.target_id ? 'Keep the selected Discord recipient.' : 'Enter the recipient’s Arc Testnet wallet address.');
    }
    return { target: row.target_id, handoff: row };
  }
  if (command.requestId) {
    const req = await first(db, `SELECT * FROM rails_payment_requests WHERE id=$1 AND target_id=$2
      AND status='OPEN' AND expires_at>now() FOR UPDATE`, [command.requestId, actor]);
    if (!req) throw absent();
    return { target: req.requester_id, request: req };
  }
  if (command.recipient.address) return { target: null };
  return { target: await resolveVerifiedUserId(db, command.recipient) };
}

async function risk(db, actor, amount, config) {
  const row = await first(db, `SELECT count(*) FILTER (WHERE created_at>now()-interval '1 hour') AS hourly,
    COALESCE(sum(amount_atomic) FILTER (WHERE authorized_at IS NOT NULL OR status NOT IN ('CANCELLED','FAILED','EXPIRED')),0) AS daily
    FROM rails_payments WHERE sender_id=$1 AND created_at>now()-interval '24 hours'`, [actor]);
  if (BigInt(row.hourly) >= BigInt(config.hourlyIntentLimit ?? 15)) throw paymentError(429, 'Hourly payment limit reached.', 'hourly_intents');
  if (BigInt(row.daily) + BigInt(amount) > BigInt(config.dailyAmountLimitAtomic ?? '200000000')) {
    throw paymentError(409, 'Daily testnet payment limit reached.', 'daily_amount');
  }
}

export async function createPayment(db, actor, key, command, kind, config, correlation, identityScope) {
  const requestMode = kind === 'request';
  const table = requestMode ? 'rails_payment_requests' : 'rails_payments';
  const owner = requestMode ? 'requester_id' : 'sender_id';
  // Retain the V1 digest for retries of rows created before references were normalized.
  const selection = command.recipient;
  const reference = selection?.username ? ['username', selection.username] :
    selection?.address ? ['wallet', selection.address] : selection?.externalUserId;
  const fingerprint = digest(JSON.stringify([reference,command.startId,command.requestId,command.amount,command.provider]));
  // Serialize this operation key without locking accounts in conflicting order.
  await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [kind + actor + key]);
  const existing = await first(db, 'SELECT * FROM ' + table + ' WHERE ' + owner + '=$1 AND idempotency_key=$2', [actor, key]);
  if (existing) {
    if (existing.request_fingerprint !== fingerprint) throw paymentError(409, 'This idempotency key has different payment details.', 'idempotency_mismatch');
    return { row: existing, created: false };
  }
  await unpaused(db);
  const { target, request, handoff } = await resolve(db, command, actor, kind);
  const recipientKind = request?.recipient_kind ?? (selection?.username ? 'username' : selection?.address ? 'wallet' : 'discord');
  const source = request?.source_origin ?? (handoff ? 'discord' : 'web');
  const { sender, recipient } = await requireParticipants(db, actor, target, {kind: recipientKind, source, address: selection?.address}, identityScope);
  if ((selection?.externalUserId && selection.externalUserId !== recipient.externalUserId) ||
      (selection?.username && selection.username !== recipient.username)) throw absent();
  if (handoff && (handoff.target_discord_id !== recipient.externalUserId || handoff.actor_discord_id !== sender.externalUserId)) throw absent();
  if (request && (request.target_discord_id !== sender.externalUserId || request.requester_discord_id !== recipient.externalUserId ||
      (recipientKind === 'username' && (request.target_username !== sender.username || request.requester_username !== recipient.username)))) throw absent();
  if (command.startId) {
    const prior = await first(db, 'SELECT id FROM ' + table + ' WHERE source_start_id=$1', [command.startId]);
    if (prior) throw paymentError(409, 'This Discord interaction has already been used.', 'duplicate_interaction');
  }
  const amount = request?.amount_atomic ?? command.amount;
  const provider = request?.provider ?? command.provider;
  if (provider === 'arc-testnet' && config.paymentProvider !== 'arc-testnet') throw paymentError(400, 'Arc Testnet is disabled.');
  if (requestMode) {
    if (recipientKind === 'username' && !sender.username) throw paymentError(409, 'Choose your Rails username before requesting USDC.');
    const counts = await first(db, `SELECT count(*) FILTER (WHERE created_at>now()-interval '1 hour') AS hourly,
      count(*) FILTER (WHERE target_id=$2 AND (status='DECLINED' OR (status='OPEN' AND expires_at>now()))) AS repeated
      FROM rails_payment_requests WHERE requester_id=$1 AND created_at>now()-interval '24 hours'`, [actor,target]);
    if (BigInt(counts.hourly) >= 5n || BigInt(counts.repeated) > 0n) throw paymentError(429, 'Payment request frequency limit reached.', 'request_frequency');
    const row = await first(db, `INSERT INTO rails_payment_requests(id,requester_id,target_id,requester_discord_id,
      target_discord_id,provider,amount_atomic,source_start_id,idempotency_key,request_fingerprint,
      requester_username,target_username,recipient_kind,source_origin)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
      [randomUUID(),actor,target,sender.externalUserId,recipient.externalUserId,provider,amount,command.startId,key,fingerprint,
        sender.username,recipient.username,recipientKind,source]);
    await audit(db, actor, 'payment_request.created', row.id, correlation);
    await notify(db,target,'request.received',row.id);
    return { row, created: true };
  }
  await risk(db, actor, amount, config);
  const row = await first(db, `INSERT INTO rails_payments(id,sender_id,recipient_id,sender_identity_id,recipient_identity_id,
    sender_discord_id,recipient_discord_id,sender_destination_id,recipient_destination_id,sender_address,recipient_address,
    provider,amount_atomic,source_start_id,payment_request_id,idempotency_key,request_fingerprint,challenge_nonce,
    sender_username,recipient_username,recipient_kind,source_origin,status)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,'AWAITING_AUTHORIZATION') RETURNING *`,
    [randomUUID(),actor,target,sender.identityId,recipient.identityId,sender.externalUserId,recipient.externalUserId,
      sender.destinationId,recipient.destinationId,sender.address,recipient.address,provider,amount,command.startId,command.requestId,key,
      fingerprint,randomBytes(24).toString('hex'),sender.username,recipient.username,recipientKind,source]);
  if (request) {
    await db.query("UPDATE rails_payment_requests SET status='ACCEPTED' WHERE id=$1", [request.id]);
    await notify(db,request.requester_id,'request.accepted',request.id);
  }
  await db.query("INSERT INTO rails_payment_risk(actor_id,payment_id,decision,reason_code) VALUES($1,$2,'ALLOW','eligible_within_limits')", [actor,row.id]);
  await audit(db, actor, 'payment.created', row.id, correlation);
  await audit(db, actor, 'payment.awaiting_authorization', row.id, correlation);
  return { row, created: true };
}

export async function authorize(db, actor, id, signature, preparation, correlation, identityScope) {
  const intent = await owned(db, actor, id, correlation);
  if (intent.authorized_at && intent.authorization_digest === digest(signature) && intent.status !== 'EXPIRED') return intent;
  if (intent.status !== 'AWAITING_AUTHORIZATION' || new Date(intent.expires_at) <= new Date()) throw paymentError(409, 'This intent cannot be authorized.');
  await unpaused(db);
  await checkCurrentTerms(db,intent,identityScope);
  if (preparation.nonce != null) {
    const busy = await first(db, `SELECT id FROM rails_payments WHERE sender_address=$1 AND transaction_nonce=$2
      AND provider='arc-testnet' AND status IN ('AUTHORIZED','SUBMITTED','PROCESSING','RECONCILIATION_REQUIRED','REORG_DETECTED')
      AND (expires_at>now() OR reference IS NOT NULL) LIMIT 1`, [intent.sender_address, preparation.nonce]);
    if (busy) throw paymentError(409, 'Another payment is using this wallet nonce. Resolve or cancel it first.', 'wallet_nonce_busy');
  }
  const updated = await first(db, `UPDATE rails_payments SET authorized_at=clock_timestamp(),authorization_digest=$2,anchor_block=$3,
    scan_cursor=$3,transaction_nonce=$4,estimated_network_fee_wei=$5 WHERE id=$1 AND expires_at>clock_timestamp() RETURNING *`,
    [id, digest(signature), preparation.anchor, preparation.nonce, preparation.gasFee]);
  if (!updated) throw paymentError(409, 'This authorization has expired.');
  return setStatus(db, updated, 'AUTHORIZED', actor, correlation);
}

export async function cancel(db, actor, id, correlation) {
  const row = await owned(db, actor, id, correlation);
  if (row.status === 'CANCELLED') return row;
  if (!['AWAITING_AUTHORIZATION','AUTHORIZED','REQUIRES_REVIEW'].includes(row.status)) throw paymentError(409, 'This intent cannot be cancelled.');
  return setStatus(db, row, 'CANCELLED', actor, correlation);
}

export async function releasePrepared(db,actor,id,preparation,correlation,identityScope) {
  const row = await owned(db,actor,id,correlation);
  if (row.provider !== 'arc-testnet' || row.status !== 'AUTHORIZED') throw paymentError(409,'This payment is unavailable for broadcast.');
  await unpaused(db);
  await checkCurrentTerms(db,row,identityScope);
  if (String(row.transaction_nonce) !== preparation.nonce) {
    throw paymentError(409,'The wallet nonce has changed. Check wallet activity and the payment status before continuing.','wallet_nonce_changed');
  }
  const fresh = await first(db,`UPDATE rails_payments SET estimated_network_fee_wei=$2 WHERE id=$1
    AND expires_at>clock_timestamp() RETURNING *`,[id,preparation.gasFee]);
  if (!fresh) throw paymentError(409,'This authorization has expired.');
  return fresh;
}

async function beginSubmission(db, row, actor, correlation) {
  if (row.status === 'AUTHORIZED') return setStatus(db, row, 'SUBMITTED', actor, correlation);
  if (['CANCELLED','EXPIRED','REQUIRES_REVIEW'].includes(row.status)) return setStatus(db, row, 'RECONCILIATION_REQUIRED', actor, correlation);
  return row;
}

export async function reportSubmission(db, user, id, hash, correlation, provider, identityScope) {
  let row = await owned(db, user, id, correlation);
  if (!row.authorized_at) throw paymentError(409, 'Authorize this payment in your wallet first.');
  if (row.provider === 'mock') {
    if (hash) throw paymentError(400, 'Simulations do not accept a blockchain hash.');
    if (row.status === 'SETTLED') return row;
    if (row.status !== 'AUTHORIZED') throw paymentError(409, 'This simulation cannot be submitted.');
    await unpaused(db);
    // Simulation execution is still controlled by Rails and must respect a changed destination.
    await checkCurrentTerms(db,row,identityScope);
    row = await beginSubmission(db, row, user, correlation);
    const simulated = await provider.inspect(row);
    await db.query('UPDATE rails_payments SET reference=$2 WHERE id=$1', [id,simulated.reference]);
    row = await setStatus(db, row, 'PROCESSING', null, correlation);
    return setStatus(db, row, 'SETTLED', null, correlation);
  }
  if (!hash) throw paymentError(400, 'A testnet transaction hash is required.');
  const prior = await first(db, 'SELECT status FROM rails_payment_submissions WHERE payment_id=$1 AND tx_hash=$2', [id, hash]);
  if (!prior) {
    const counts = await first(db, 'SELECT count(*) AS n FROM rails_payment_submissions WHERE payment_id=$1', [id]);
    if (BigInt(counts.n) >= 8n) throw paymentError(429, 'This intent already has eight reported hashes.', 'submission_frequency');
    await db.query('INSERT INTO rails_payment_submissions(payment_id,tx_hash) VALUES($1,$2)', [id,hash]);
    await audit(db, user, 'payment.hash_reported', id, correlation);
  }
  row = await beginSubmission(db, row, user, correlation);
  await db.query('UPDATE rails_payments SET next_check_at=now() WHERE id=$1', [id]);
  return row;
}

export async function applyEvidence(db, id, hash, evidence, correlation, lease) {
  let row = await first(db, 'SELECT * FROM rails_payments WHERE id=$1 FOR UPDATE', [id]);
  if (!row?.authorized_at || (lease && lease !== row.reconciliation_token) || evidence.outcome === 'unknown') return row;
  const actor = null;
  // Contradictory final receipts for the very same block are a provider
  // integrity incident. A previously failed transfer stays failed; an earlier
  // success is withdrawn while the discrepancy is investigated.
  if (row.block_hash && row.block_hash === evidence.blockHash &&
      ((row.status === 'SETTLED' && ['failed','discrepancy'].includes(evidence.outcome)) ||
       (row.status === 'FAILED' && evidence.outcome === 'settled'))) {
    const prior = await first(db,"SELECT 1 FROM rails_payment_risk WHERE payment_id=$1 AND reason_code='contradictory_receipt' LIMIT 1",[id]);
    if (!prior) {
      await db.query("INSERT INTO rails_payment_risk(payment_id,decision,reason_code) VALUES($1,'REQUIRES_REVIEW','contradictory_receipt')",[id]);
      await audit(db,null,'payment.receipt_discrepancy',id,correlation);
    }
    return row.status === 'SETTLED' ? setStatus(db,row,'RECONCILIATION_REQUIRED',actor,correlation) : row;
  }
  if (evidence.outcome === 'nonce_consumed') {
    if (row.reference || ['FAILED','SETTLED','RECONCILIATION_REQUIRED'].includes(row.status)) return row;
    row = await beginSubmission(db,row,actor,correlation);
    await audit(db,actor,'payment.nonce_consumed_without_match',id,correlation);
    return setStatus(db,row,'RECONCILIATION_REQUIRED',actor,correlation);
  }
  if (evidence.outcome === 'unrelated') {
    const changed = await db.query(`UPDATE rails_payment_submissions SET status='unrelated' WHERE payment_id=$1 AND tx_hash=$2 AND status='reported'`, [id,hash]);
    if (changed.rowCount) await audit(db, actor, 'payment.unrelated_reference', id, correlation);
    return row;
  }
  if (evidence.outcome === 'nonce_discrepancy') {
    const changed = await db.query(`INSERT INTO rails_payment_submissions(payment_id,tx_hash,status) VALUES($1,$2,'discrepancy')
      ON CONFLICT(payment_id,tx_hash) DO UPDATE SET status='discrepancy' WHERE rails_payment_submissions.status<>'discrepancy'`, [id,hash]);
    if (changed.rowCount) await audit(db, null, 'payment.alternative_transaction', id, correlation);
    row = await beginSubmission(db, row, actor, correlation);
    if (row.status === 'FAILED') return row;
    return setStatus(db, row, 'RECONCILIATION_REQUIRED', actor, correlation);
  }
  if (row.reference && row.reference !== hash) {
    // A different canonical transaction with this wallet, nonce and commitment
    // proves replacement. Keep the original reference in the append-only audit trail.
    if (!evidence.blockHash) return row;
    row = await setStatus(db, row, 'REORG_DETECTED', actor, correlation);
    await db.query("UPDATE rails_payment_submissions SET status='orphaned' WHERE payment_id=$1 AND tx_hash=$2", [id,row.reference]);
    await db.query('UPDATE rails_payments SET reference=$2 WHERE id=$1', [id,hash]);
    await audit(db, actor, 'payment.canonical_replacement', id, correlation);
  }
  row = await beginSubmission(db, row, actor, correlation);
  if (evidence.reference) {
    await db.query(`INSERT INTO rails_payment_submissions(payment_id,tx_hash,status) VALUES($1,$2,'bound')
      ON CONFLICT(payment_id,tx_hash) DO UPDATE SET status='bound' WHERE rails_payment_submissions.status<>'bound'`, [id,hash]);
    if (!row.reference) await db.query('UPDATE rails_payments SET reference=$2 WHERE id=$1', [id,hash]);
  }
  const replacedBlock = evidence.blockHash && row.block_hash && row.block_hash !== evidence.blockHash;
  const lostDepth = row.status === 'SETTLED' && evidence.outcome === 'pending' && evidence.blockHash;
  if (evidence.outcome === 'reorg' || replacedBlock || lostDepth) {
    if (row.status !== 'REORG_DETECTED' && row.block_number) {
      await db.query(`UPDATE rails_payments SET scan_cursor=LEAST(scan_cursor,GREATEST(anchor_block,block_number-3))
        WHERE id=$1`,[id]);
    }
    row = await setStatus(db, row, 'REORG_DETECTED', actor, correlation);
    if (evidence.outcome === 'reorg') return row;
  }
  if (evidence.blockHash) {
    if (row.block_hash !== evidence.blockHash && evidence.blockTimestamp &&
        BigInt(evidence.blockTimestamp) > BigInt(Math.floor(new Date(row.expires_at).getTime() / 1000))) {
      await audit(db,actor,'payment.late_confirmation',id,correlation);
    }
    await db.query('UPDATE rails_payments SET block_number=$2,block_hash=$3 WHERE id=$1', [id,evidence.blockNumber,evidence.blockHash]);
  }
  const conflict = await first(db,"SELECT 1 FROM rails_payment_risk WHERE payment_id=$1 AND reason_code='contradictory_receipt' LIMIT 1",[id]);
  if (conflict) return row.status === 'FAILED' ? row : setStatus(db,row,'RECONCILIATION_REQUIRED',actor,correlation);
  if (evidence.outcome === 'discrepancy') {
    if (row.status !== 'RECONCILIATION_REQUIRED') await audit(db,actor,'payment.receipt_discrepancy',id,correlation);
    return row.status === 'FAILED' ? row : setStatus(db, row, 'RECONCILIATION_REQUIRED', actor, correlation);
  }
  if (evidence.outcome === 'failed') return setStatus(db, row, 'FAILED', actor, correlation);
  if (['SETTLED','FAILED'].includes(row.status)) return row;
  const alternate = await first(db, "SELECT 1 AS found FROM rails_payment_submissions WHERE payment_id=$1 AND status='discrepancy' LIMIT 1", [id]);
  if (alternate) return setStatus(db, row, 'RECONCILIATION_REQUIRED', actor, correlation);
  row = await setStatus(db, row, 'PROCESSING', actor, correlation);
  return evidence.outcome === 'settled' ? setStatus(db, row, 'SETTLED', actor, correlation) : row;
}
