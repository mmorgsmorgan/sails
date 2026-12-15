import { randomBytes, randomUUID } from 'node:crypto';
import { getAddress, isAddress, recoverMessageAddress, zeroAddress } from 'viem';
import { createSiweMessage } from 'viem/siwe';
import { accountMutationProof } from './privy-proof.js';
import {
  audit, fail, fields, lockSession, requireSession, transaction, validId,
} from './identity-security.js';

export const walletChainId = 5042002;
const columns = 'id,address,network,is_default AS "isDefault",status,verified_at AS "verifiedAt"';

export function walletMessage(origin, userId, address, challengeId, issuedAt, expiresAt, keepExisting = false) {
  const site = new URL(origin);
  return createSiweMessage({
    address: getAddress(address), domain: site.host, uri: site.origin, version: '1',
    chainId: walletChainId, nonce: randomBytes(24).toString('hex'), issuedAt,
    requestId: challengeId, expirationTime: expiresAt,
    statement: (keepExisting ? 'Verify this wallet for Rails account ' :
      'Verify and set this wallet as the default Rails payment destination for account ') + userId + '.',
  });
}

export function registerWalletRoutes(router, deps) {
  const {pool,config} = deps;
  const session = requireSession(deps);
  const privy = config.authMode === 'privy';

  async function lockWalletAction(client, req, action, proof, expires) {
    await lockSession(client, req.auth, proof);
    if (!privy) return;
    const consumed = await client.query(`INSERT INTO rails_wallet_action_proofs(session_id,action,expires_at)
      SELECT $1,$2,$3::timestamptz WHERE $3::timestamptz>clock_timestamp() ON CONFLICT DO NOTHING`,
    [req.auth.sessionId,action,expires]);
    if (!consumed.rowCount) throw fail(409, 'Confirm this wallet change again.');
  }

  router.get('/payment-destinations', session, async (req,res) => {
    const { rows } = await pool.query('SELECT ' + columns +
      " FROM rails_destinations WHERE user_id=$1 AND status='active' ORDER BY is_default DESC,verified_at DESC", [req.auth.userId]);
    res.json({ destinations: rows });
  });

  router.post('/payment-destinations/challenge', session, async (req,res) => {
    const { address: input, ...credentials } = fields(req.body,privy ? ['address','expires','signature'] : ['address','password']);
    if (typeof input !== 'string' || !isAddress(input) || input.toLowerCase() === zeroAddress) {
      throw fail(400, 'A valid Arc testnet wallet address is required.');
    }
    const address = input.toLowerCase();
    const action = 'verify wallet ' + address;
    const proof = await accountMutationProof(req,deps,action,credentials);
    const challengeId = randomUUID();
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + 5 * 60_000);
    const message = walletMessage(config.appOrigin, req.auth.userId, address, challengeId, issuedAt, expiresAt, privy);
    await transaction(pool, async client => {
      await lockWalletAction(client,req,action,proof,credentials.expires);
      await client.query(`INSERT INTO rails_wallet_challenges(id,user_id,session_id,address,message,expires_at)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(user_id) DO UPDATE SET
        id=excluded.id,session_id=excluded.session_id,address=excluded.address,message=excluded.message,expires_at=excluded.expires_at`,
        [challengeId,req.auth.userId,req.auth.sessionId,address,message,expiresAt]);
    });
    res.json({challengeId,message,expiresAt,chainId:walletChainId});
  });

  router.post('/payment-destinations', session, async (req,res) => {
    const {challengeId,signature} = fields(req.body,['challengeId','signature']);
    if (!validId(challengeId) || typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
      throw fail(400, 'A valid wallet challenge and EOA signature are required.');
    }
    const params = [challengeId,req.auth.userId,req.auth.sessionId];
    const select = ' WHERE id=$1 AND user_id=$2 AND session_id=$3 AND expires_at>clock_timestamp()';
    const { rows } = await pool.query('SELECT address,message FROM rails_wallet_challenges' + select,params);
    const challenge = rows[0];
    if (!challenge) throw fail(410, 'Wallet challenge has expired or was already used.');
    let signer;
    try { signer = await recoverMessageAddress({message:challenge.message,signature}); }
    catch { /* malformed signatures are rejected along with signatures for another wallet */ }
    if (signer?.toLowerCase() !== challenge.address) {
      await audit(pool,req,req.auth.userId,'wallet.verification_failed',challengeId);
      throw fail(403, 'Wallet ownership was not verified.');
    }
    let destination;
    try {
      destination = await transaction(pool, async client => {
        await lockSession(client,req.auth);
        const consumed = await client.query('DELETE FROM rails_wallet_challenges' + select,params);
        if (!consumed.rowCount) throw fail(410, 'Wallet challenge has expired or was already used.');
        const previous = await client.query('SELECT ' + columns + " FROM rails_destinations WHERE user_id=$1 AND is_default FOR UPDATE", [req.auth.userId]);
        if (privy) {
          const existing = await client.query('SELECT ' + columns + " FROM rails_destinations WHERE user_id=$1 AND address=$2 AND status='active'", [req.auth.userId,challenge.address]);
          if (existing.rowCount) {
            await audit(client,req,req.auth.userId,'wallet.reverified',existing.rows[0].id);
            return existing.rows[0];
          }
        }
        if (previous.rows[0]?.address === challenge.address) {
          await audit(client,req,req.auth.userId,'wallet.reverified',previous.rows[0].id);
          return previous.rows[0];
        }
        if (!privy && previous.rowCount) {
          await client.query("UPDATE rails_destinations SET status='disabled',is_default=false WHERE id=$1",[previous.rows[0].id]);
          await audit(client,req,req.auth.userId,'wallet.removed',previous.rows[0].id);
        }
        const saved = await client.query('INSERT INTO rails_destinations(id,user_id,address,is_default) VALUES($1,$2,$3,$4) RETURNING ' + columns,
          [randomUUID(),req.auth.userId,challenge.address,!privy || !previous.rowCount]);
        await audit(client,req,req.auth.userId,'wallet.verified',saved.rows[0].id);
        return saved.rows[0];
      });
    } catch (err) {
      if (err.code === '23505' && err.constraint === 'rails_destinations_address') throw fail(409,'This wallet is already in use.');
      throw err;
    }
    res.status(201).json({destination});
  });

  router.post('/payment-destinations/:id/default', session, async (req,res) => {
    const id = req.params.id.toLowerCase();
    if (!validId(id)) throw fail(404,'Wallet not found.');
    const action = 'set receiving wallet ' + id;
    const proof = await accountMutationProof(req,deps,action);
    const destination = await transaction(pool,async client => {
      await lockWalletAction(client,req,action,proof,req.body.expires);
      const target = await client.query("SELECT id FROM rails_destinations WHERE user_id=$1 AND id=$2 AND status='active'",[req.auth.userId,id]);
      if (!target.rowCount) throw fail(404,'Wallet not found.');
      await client.query('UPDATE rails_destinations SET is_default=false WHERE user_id=$1 AND is_default AND id<>$2',[req.auth.userId,id]);
      const {rows} = await client.query('UPDATE rails_destinations SET is_default=true WHERE id=$1 RETURNING ' + columns,[id]);
      await audit(client,req,req.auth.userId,'wallet.default_changed',id);
      return rows[0];
    });
    res.json({destination});
  });

  router.delete('/payment-destinations/:id', session, async (req,res) => {
    const id = req.params.id.toLowerCase();
    if (!validId(id)) throw fail(404, 'Wallet not found.');
    const action = 'disconnect wallet ' + id;
    const proof = await accountMutationProof(req,deps,action);
    await transaction(pool, async client => {
      await lockWalletAction(client,req,action,proof,req.body.expires);
      const result = await client.query(`UPDATE rails_destinations SET status='disabled',is_default=false
        WHERE user_id=$1 AND id=$2 AND status='active'`, [req.auth.userId,id]);
      if (!result.rowCount) throw fail(404,'Wallet not found.');
      await client.query('DELETE FROM rails_wallet_challenges WHERE user_id=$1',[req.auth.userId]);
      await audit(client,req,req.auth.userId,'wallet.removed',id);
    });
    res.sendStatus(204);
  });
}
