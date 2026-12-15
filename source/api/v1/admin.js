import { randomBytes, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, unlink, rmdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readConfig } from './config.js';
import { makePool } from './db.js';

const reads = new Set(['status','alerts','audit','review']);
const commands = new Set([...reads,'pause','resume','suspend-user','restore-user','revoke-sessions','disable-identity']);
const needsTarget = new Set(['suspend-user','restore-user','revoke-sessions','disable-identity']);
const uuid = /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i;
export async function adminCommand({pool,principal,command,target,verifyOperator,origin}) {
  if (!/^[a-z][a-z0-9_]{0,40}$/.test(principal || '') || !commands.has(command) ||
     (needsTarget.has(command) ? !uuid.test(target || '') : target !== undefined)) throw Error('Invalid operator, action or target');
  // Both a personal database login and a fresh signature over this exact operation are required.
  const {rows}=await pool.query(`SELECT current_user AS principal,
    pg_has_role(current_user,(SELECT oid FROM pg_roles WHERE rolname='rails_operator'),'member') AS allowed,
    current_database() AS database`);
  if (rows[0].principal !== principal || rows[0].allowed !== true) throw Error('Operator role required');
  const stamp=Date.now(), correlation=randomUUID();
  await verifyOperator(JSON.stringify({namespace:'rails-security',database:rows[0].database,origin,principal,command,target,correlation,
    time:new Date(stamp).toISOString(),nonce:randomBytes(32).toString('hex')}));
  if (Date.now()-stamp>60000) throw Error('Operator approval expired');
  const result=await pool.query('SELECT rails_operator_action($1,$2,$3) AS result',[command,target ?? null,correlation]);
  return result.rows[0].result;
}

export async function verifyOperatorSignature({principal,identityFile,allowedSigners}, challenge) {
  if (!identityFile || !allowedSigners) throw Error('Configure the operator key and authorized signers');
  const run=(args) => spawnSync('ssh-keygen',args,{input:challenge,encoding:'utf8',timeout:55000,maxBuffer:65536});
  const signed=run(['-Y','sign','-f',identityFile,'-n','rails-security']);
  if (signed.status!==0) throw Error('Operator signing failed');
  const dir=await mkdtemp(join(tmpdir(),'rails-signature-'));
  const file=join(dir,'approval.sig');
  try {
    await writeFile(file,signed.stdout,{mode:0o600});
    const verified=run(['-Y','verify','-I',principal,'-f',allowedSigners,'-n','rails-security','-s',file]);
    if (verified.status!==0) throw Error('Unrecognized operator signature');
  } finally { await unlink(file).catch(()=>{}); await rmdir(dir); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env=process.env;
  if (!env.RAILS_ADMIN_DATABASE_URL) throw Error('A personal operator database connection is required');
  const config=readConfig({...env,DATABASE_URL:env.RAILS_ADMIN_DATABASE_URL});
  const pool=makePool(config);
  try {
    const [command,target,...extra]=process.argv.slice(2);
    if (extra.length) throw Error('Unexpected arguments');
    const principal=env.RAILS_ADMIN_PRINCIPAL;
    const result=await adminCommand({pool,principal,command,target,origin:config.appOrigin,verifyOperator:challenge =>
      verifyOperatorSignature({principal,identityFile:env.RAILS_ADMIN_IDENTITY_FILE,allowedSigners:env.RAILS_ADMIN_ALLOWED_SIGNERS},challenge)});
    console.log(JSON.stringify(result,null,2));
  } catch(e) { console.error(e.code ? 'Operator database operation failed' : e.message); process.exitCode=1; }
  finally { await pool.end(); }
}
