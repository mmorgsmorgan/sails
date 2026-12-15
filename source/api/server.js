import { createApp } from './v1/app.js';
import { readConfig } from './v1/config.js';
import { makePool, migrate } from './v1/db.js';
import { startWorker } from './v1/worker.js';
const config=readConfig();
const pool=makePool(config);
try {
  if (config.stage !== 'staging') await migrate(pool);
  await pool.query('SELECT singleton FROM rails_controls');
  const stopWorker=startWorker({pool,config});
  const server=createApp({pool,config}).listen(config.port, () => console.log(JSON.stringify({event:'rails_listening',port:config.port,provider:config.paymentProvider})));
  let stopping=false;
  const close=async () => {
    if (stopping) return;
    stopping=true;
    server.closeIdleConnections();
    await Promise.all([new Promise(resolve => server.close(resolve)),stopWorker()]);
    await pool.end();
  };
  process.once('SIGTERM',close);
  process.once('SIGINT',close);
} catch {
  console.error('Rails could not start. Check database connectivity, credentials and migrations.');
  await pool.end();
  process.exitCode=1;
}
