import { readConfig } from './config.js';
import { makePool, migrate } from './db.js';
const pool = makePool(readConfig());
try { await migrate(pool); console.log('Rails migrations applied'); }
finally { await pool.end(); }
