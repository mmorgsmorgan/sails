import { ARC_CHAIN_ID, displayAmount, paymentError } from './payment-providers.js';

export async function accountBalance(db, arc, userId) {
  const { rows } = await db.query(`SELECT address FROM rails_destinations
    WHERE user_id=$1 AND network='arc-testnet' AND status='active' AND is_default`, [userId]);
  if (!rows.length) return null;
  const { address } = rows[0];
  const atomic = await arc.balance(address);
  return { address, chainId: ARC_CHAIN_ID, currency: 'USDC', amount: displayAmount(atomic), amountAtomic: String(atomic) };
}

const receiptProjection = `tx_hash AS hash,log_index AS "logIndex",sender_address AS "senderAddress",
  recipient_address AS "recipientAddress",amount_atomic::text AS "amountAtomic",
  block_number::text AS "blockNumber",checked_at AS "checkedAt"`;
export async function inboundReceipts(db, userId, hash = null) {
  const { rows } = await db.query(`SELECT ${receiptProjection} FROM rails_inbound_receipts d WHERE user_id=$1
    AND ($2::text IS NULL OR tx_hash=$2)
    AND NOT EXISTS(SELECT 1 FROM rails_payments p WHERE p.recipient_id=$1 AND p.reference=d.tx_hash AND p.status='SETTLED')
    ORDER BY checked_at DESC,tx_hash,log_index LIMIT 50`, [userId, hash]);
  return rows.map(row => ({...row,amount:displayAmount(row.amountAtomic)}));
}

export async function checkInboundReceipt(db, arc, userId, hash) {
  const { rows } = await db.query("SELECT address FROM rails_destinations WHERE user_id=$1 AND network='arc-testnet' AND status='active'", [userId]);
  if (!rows.length) throw paymentError(409, 'Verify a receiving wallet first.');
  try {
    const entries = await arc.inboundTransfers(hash,new Set(rows.map(row => row.address)));
    if (!entries.length) throw paymentError(404, 'This receipt contains no USDC sent to a wallet you verified.');
    return entries;
  } catch (error) {
    if (error.status) throw error;
    throw paymentError(503,'Arc Testnet could not verify this receipt. Try again shortly.');
  }
}

export async function saveInboundReceipt(db, userId, hash, entries) {
  // Recheck wallet ownership after RPC and serialize refreshes of the same receipt.
  const { rows } = await db.query(`SELECT d.address FROM rails_users u JOIN rails_destinations d ON d.user_id=u.id
    WHERE u.id=$1 AND u.status='active' AND d.network='arc-testnet' AND d.status='active' FOR UPDATE OF u`, [userId]);
  const owned = new Set(rows.map(row => row.address));
  const verified = entries.filter(entry => owned.has(entry.recipient));
  if (!verified.length) throw paymentError(409,'Your verified wallet changed. Check the receipt again.');
  await db.query('DELETE FROM rails_inbound_receipts WHERE user_id=$1 AND tx_hash=$2',[userId,hash]);
  for (const entry of verified) {
    await db.query(`INSERT INTO rails_inbound_receipts(
      user_id,tx_hash,log_index,sender_address,recipient_address,amount_atomic,block_number,block_hash)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
    [userId,entry.hash,entry.index,entry.sender,entry.recipient,entry.amount,entry.blockNumber,entry.blockHash]);
  }
  return inboundReceipts(db,userId,hash);
}
