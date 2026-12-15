export function httpError(status, message) {
  return Object.assign(new Error(message), { status, expose: true });
}

export async function transaction(pool, work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

export async function audit(client, actorId, action, resourceId, correlationId = null) {
  await client.query(
    'INSERT INTO rails_audit(actor_id,action,resource_id,correlation_id) VALUES ($1,$2,$3,$4)',
    [actorId ?? null, action, resourceId ?? null, correlationId],
  );
}

export async function consumeLimit(client, key, limit, seconds) {
  const result = await client.query(
    `INSERT INTO rails_rate_windows (key,started_at,hits) VALUES ($1, now(), 1)
     ON CONFLICT (key) DO UPDATE SET
       started_at = CASE WHEN rails_rate_windows.started_at + $2 * interval '1 second' <= now()
                         THEN now() ELSE rails_rate_windows.started_at END,
       hits = CASE WHEN rails_rate_windows.started_at + $2 * interval '1 second' <= now()
                   THEN 1 ELSE LEAST(rails_rate_windows.hits+1,1000000) END
     RETURNING hits`, [key,seconds]);
  return result.rows[0].hits <= limit;
}
