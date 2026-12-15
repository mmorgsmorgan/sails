import { PrivyClient } from '@privy-io/node';
import { httpError as fail } from './shared.js';

export const socialPlatforms = ['discord', 'twitter', 'google', 'github', 'telegram'];
export function privyService(env) {
  if (!env.PRIVY_APP_ID && !env.PRIVY_APP_SECRET) return null;
  if (!env.PRIVY_APP_ID || !env.PRIVY_APP_SECRET) throw Error('Set both Privy credentials.');
  const sdk = new PrivyClient({
    appId: env.PRIVY_APP_ID,
    appSecret: env.PRIVY_APP_SECRET,
    timeout: 5000,
    maxRetries: 0,
  });
  let settings,
    expires = 0;
  return {
    appId: env.PRIVY_APP_ID,
    verify: (token) => sdk.utils().auth().verifyAccessToken(token),
    profile: (did) => sdk.users()._get(did),
    async platforms() {
      if (Date.now() >= expires) {
        const app = await sdk.apps().getSettings();
        settings = socialPlatforms.filter(
          (p) => app[p === 'telegram' ? 'telegram_auth' : p + '_oauth'] === true,
        );
        expires = Date.now() + 60000;
      }
      return settings;
    },
  };
}

export async function claimsFor(req, config) {
  const token = /^Bearer ([^\s]{1,8192})$/.exec(req.headers.authorization || '')?.[1];
  if (!token) throw fail(401, 'Sign in with Privy.');
  if (!config.privy) throw fail(503, 'Privy sign-in has not been configured.');
  try {
    const claims = await config.privy.verify(token);
    if (!claims.user_id?.startsWith('did:privy:') || !claims.session_id) throw Error();
    return claims;
  } catch {
    throw fail(401, 'Your Privy session expired. Sign in again.');
  }
}
