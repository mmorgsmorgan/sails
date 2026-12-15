import { pruneIdentityEphemera } from './identity.js';
import { reconcilePayments } from './payments.js';

export async function maintenance(pool) {
  await pruneIdentityEphemera(pool);
  await pool.query("DELETE FROM rails_discord_interactions WHERE expires_at<now()");
  await pool.query("DELETE FROM rails_rate_windows WHERE started_at<now()-interval '1 day'");
  await pool.query("DELETE FROM rails_social_starts WHERE expires_at<now()-interval '1 day'");
  const {rows}=await pool.query(`INSERT INTO rails_alerts(action,window_start,observations)
    SELECT action,date_bin('15 minutes',now(),timestamptz '2000-01-01'),count(*)::int FROM rails_audit
    WHERE created_at >= now()-interval '15 minutes' AND
      (action LIKE '%rejected%' OR action LIKE '%failed%' OR action LIKE '%denied%' OR action LIKE '%reorg%' OR action LIKE '%review%' OR action LIKE '%discrepancy%' OR action='payment.reconciliation_required')
    GROUP BY action HAVING count(*) >= CASE WHEN action LIKE '%reorg%' OR action LIKE '%discrepancy%' OR action='payment.reconciliation_required' THEN 1 ELSE 5 END
    ON CONFLICT(action,window_start) DO NOTHING RETURNING action,observations`);
  for (const row of rows) console.warn(JSON.stringify({event:'security_alert',...row}));
}

export function startWorker(deps) {
  let work=null, lastMaintenance=0;
  const tick=() => {
    if (work) return;
    work=(async () => {
      const result=await reconcilePayments(deps);
      if (result.unavailable>0) {
        const {rowCount}=await deps.pool.query(`INSERT INTO rails_alerts(action,window_start,observations)
          VALUES('provider.unavailable',date_bin('15 minutes',now(),timestamptz '2000-01-01'),$1)
          ON CONFLICT(action,window_start) DO NOTHING`,[result.unavailable]);
        if (rowCount) console.warn(JSON.stringify({event:'provider_unavailable',count:result.unavailable}));
      }
      if (Date.now()-lastMaintenance > 60000) { await maintenance(deps.pool); lastMaintenance=Date.now(); }
      await deps.pool.query('INSERT INTO rails_worker(singleton,updated_at,provider_errors) VALUES(true,now(),$1) ON CONFLICT(singleton) DO UPDATE SET updated_at=now(),provider_errors=excluded.provider_errors',[result.unavailable]);
    })().catch(() => console.error(JSON.stringify({event:'worker_failed'}))).finally(() => {work=null;});
  };
  tick();
  const timer=setInterval(tick,10000);
  return async () => { clearInterval(timer); await work; };
}
