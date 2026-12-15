export function railsUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim().replace(/^@/, '');
  return /^[A-Za-z][A-Za-z0-9_]{2,23}$/.test(username) ? username.toLowerCase() : null;
}

export async function resolveVerifiedUserId(db, { platform, externalUserId, username }) {
  if (username) {
    const { rows } = await db.query("SELECT id FROM rails_users WHERE username=$1 AND status='active'", [username]);
    return rows[0]?.id ?? null;
  }
  const { rows } = await db.query(
    `SELECT i.user_id FROM rails_identities i JOIN rails_users u ON u.id=i.user_id
     WHERE i.platform=$1 AND i.external_user_id=$2 AND i.status='active'
       AND i.verified_at IS NOT NULL AND u.status='active'`,
    [platform, externalUserId],
  );
  return rows[0]?.user_id ?? null;
}

// Both destination and identity mutations lock the same accounts. Stable lock
// ordering serializes opposite-direction payments and concurrent changes.
export async function lockVerifiedParticipants(db, senderId, recipientId, { platform, network, privy, address }) {
  if ((!recipientId && !address) || senderId === recipientId) return null;
  const ids = recipientId ? [senderId, recipientId] : [senderId];
  const accounts = await db.query('SELECT id,status,username,privy_did FROM rails_users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE', [ids]);
  if (accounts.rowCount !== ids.length || accounts.rows.some(account => account.status !== 'active')) return null;

  const { rows: destinations } = await db.query(
    `SELECT user_id AS "userId",id AS "destinationId",address FROM rails_destinations
     WHERE user_id=ANY($1::uuid[]) AND network=$2 AND status='active' AND is_default ORDER BY user_id FOR SHARE`,
    [ids, network],
  );
  if (destinations.length !== ids.length) return null;
  const participants = new Map(accounts.rows.map(account => [account.id, {
    ...destinations.find(row => row.userId === account.id), username: account.username,
    identityId: null, externalUserId: null,
  }]));

  if (platform) {
    const { rows } = await db.query(
      `SELECT user_id AS "userId",id AS "identityId",source,external_user_id AS "externalUserId"
       FROM rails_identities WHERE user_id=ANY($1::uuid[]) AND platform=$2 AND status='active'
       AND verified_at IS NOT NULL ORDER BY user_id FOR SHARE`,
      [ids, platform],
    );
    if (rows.length !== ids.length) return null;
    // A provider link can be revoked outside Rails.
    const current = await Promise.all(rows.filter(row => row.source === 'privy').map(async row => {
      const did = accounts.rows.find(account => account.id === row.userId).privy_did;
      if (!privy || !did) return false;
      let user;
      try { user = await privy.profile(did); } catch {
        throw Object.assign(new Error('Privy could not confirm a Discord link. Try again.'), { status: 503, expose: true });
      }
      return user.id === did && user.linked_accounts?.some(a => a.type === platform + '_oauth' && a.subject === row.externalUserId);
    }));
    if (current.some(result => result !== true)) return null;
    for (const row of rows) Object.assign(participants.get(row.userId), row);
  }
  const sender = participants.get(senderId);
  const recipient = recipientId ? participants.get(recipientId) :
    { userId: null, address, destinationId: null, username: null, identityId: null, externalUserId: null };
  if (sender.address === recipient.address) return null;
  return { sender, recipient };
}
