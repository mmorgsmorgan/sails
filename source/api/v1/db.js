import pg from 'pg';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { transaction } from './shared.js';

export function makePool(config) {
  const url = new URL(config.databaseUrl);
  // URL sslmode and inline certificates override node-postgres SSL options.
  if (['sslmode','ssl','sslcert','sslkey','sslrootcert'].some(k => url.searchParams.has(k))) throw new Error('Set PG_CA_PEM for verified TLS; remove SSL parameters from DATABASE_URL');
  const localSocket = (url.searchParams.get('host') || '').startsWith('/');
  const ssl = (config.stage === 'staging' && !localSocket) || config.databaseCa
    ? { rejectUnauthorized:true, ...(config.databaseCa ? {ca:config.databaseCa.replaceAll('\\n','\n')} : {}) } : false;
  const pool = new pg.Pool({ connectionString:config.databaseUrl, ssl, max:12, connectionTimeoutMillis:2500, statement_timeout:10000, application_name:'rails-v1' });
  pool.on('error', () => console.error(JSON.stringify({event:'db_connection_error'})));
  return pool;
}

const directory = new URL('./migrations/',import.meta.url);
export async function migrate(pool) {
  const files = (await readdir(directory)).filter(f => /^\d+_[a-z_]+\.sql$/.test(f)).sort();
  await transaction(pool, async client => {
    await client.query('SELECT pg_advisory_xact_lock(721546088)');
    await client.query('CREATE TABLE IF NOT EXISTS rails_migrations (name text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())');
    for (const name of files) {
      const sql = await readFile(new URL(name,directory),'utf8');
      const digest = createHash('sha256').update(sql).digest('hex');
      const previous = (await client.query('SELECT digest FROM rails_migrations WHERE name=$1',[name])).rows[0];
      if (previous) {
        if (previous.digest !== digest) throw new Error('Applied migration changed: ' + name);
        continue;
      }
      await client.query(sql);
      await client.query('INSERT INTO rails_migrations(name,digest) VALUES($1,$2)',[name,digest]);
    }
  });
}
