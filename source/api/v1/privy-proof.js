import { recoverMessageAddress } from 'viem';
import { fail, fields, passwordProof, requireSession } from './identity-security.js';

function confirmation(req, config, action, expires) {
  return [
    'Rails account security · ' + config.appOrigin,
    'Confirm ' + action,
    'Rails account: ' + req.auth.userId,
    'Session: ' + req.auth.sessionId,
    'Expires: ' + expires,
  ].join('\n');
}

export function registerProofRoute(router, deps) {
  if (deps.config.authMode !== 'privy') return;
  router.post('/auth/confirmation', requireSession(deps), async (req, res) => {
    const { action } = fields(req.body, ['action']);
    if (
      action !== 'close this Rails account' &&
      (typeof action !== 'string' ||
        !/^(?:(?:revoke session|disconnect identity|set receiving wallet|disconnect wallet) [a-f0-9-]{36}|(?:verify wallet) 0x[a-f0-9]{40})$/.test(action))
    )
      throw fail(400, 'Invalid security action.');
    if (!req.auth.embeddedAddress) throw fail(409, 'Your embedded wallet must finish setup first.');
    const expires = new Date(Date.now() + 120000).toISOString();
    res.json({ message: confirmation(req, deps.config, action, expires), expires });
  });
}

export async function accountMutationProof(req, { pool, config }, operation, body = req.body) {
  if (config.authMode !== 'privy')
    return passwordProof(pool, req, fields(body, ['password']).password);
  const { expires, signature } = fields(body, ['expires', 'signature']);
  const deadline = Date.parse(expires);
  if (
    typeof expires !== 'string' || typeof signature !== 'string' || !Number.isFinite(deadline) ||
    deadline <= Date.now() ||
    deadline > Date.now() + 120000 ||
    !/^0x[0-9a-f]{130}$/i.test(signature)
  )
    throw fail(403, 'Wallet confirmation expired or invalid.');
  const action =
    operation || (req.params.id ? 'revoke session ' + req.params.id : 'close this Rails account');
  let signer;
  try {
    signer = await recoverMessageAddress({
      message: confirmation(req, config, action, expires),
      signature,
    });
  } catch {
    /* Invalid proof. */
  }
  if (!signer || signer.toLowerCase() !== req.auth.embeddedAddress)
    throw fail(403, 'Confirm this action with your Privy wallet.');
}
