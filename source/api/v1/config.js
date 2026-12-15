import { privyService } from './privy-service.js';
import { randomBytes } from 'node:crypto';

const loopback = new Set(['localhost','[::1]','127.0.0.1']);
function integer(value, fallback, max, name) {
  const n = Number(value ?? fallback);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) throw new Error('Invalid ' + name);
  return n;
}

export function readConfig(env = process.env) {
  const stage = env.APP_ENV || 'development';
  if (!['development','test','staging'].includes(stage)) throw new Error('Unsupported APP_ENV');
  if (env.NODE_ENV === 'production' && stage !== 'staging') throw new Error('Production builds require staging configuration');
  const origin = new URL(env.APP_URL || 'http://localhost:3000');
  if (origin.href !== origin.origin + '/' || (origin.protocol !== 'https:' &&
    (stage === 'staging' || origin.protocol !== 'http:' || !loopback.has(origin.hostname)))) throw new Error('Invalid APP_URL');
  const provider = env.PAYMENT_PROVIDER || 'mock';
  if (!['mock','arc-testnet'].includes(provider) || (env.BLOCKCHAIN_CHAIN_ID && env.BLOCKCHAIN_CHAIN_ID !== '5042002') ||
    (env.TEST_TOKEN_ADDRESS && env.TEST_TOKEN_ADDRESS.toLowerCase() !== '0x3600000000000000000000000000000000000000')) throw new Error('Unsupported payment network, asset or provider');
  const rpc = new URL(env.ARC_TESTNET_RPC || 'https://rpc.testnet.arc.io');
  if (rpc.protocol !== 'https:' || rpc.username || rpc.password) throw new Error('ARC_TESTNET_RPC requires HTTPS');
  const fixtureAuth=stage==='test' && !env.PRIVY_APP_ID;
  const discord = [env.DISCORD_CLIENT_ID,env.DISCORD_CLIENT_SECRET,env.DISCORD_PUBLIC_KEY,env.DISCORD_TEST_GUILD_ID];
  const discordEnabled = discord.some(Boolean);
  if (discordEnabled && (![discord[0],discord[2],discord[3]].every(Boolean) || (fixtureAuth && !discord[1]) || !/^\d{16,20}$/.test(discord[0]) ||
    !/^\d{16,20}$/.test(discord[3]) || !/^[a-f\d]{64}$/i.test(discord[2]))) throw new Error('Incomplete or invalid Discord test application configuration');
  const callback = origin.origin + '/api/v1/identities/discord/callback';
  if (env.DISCORD_REDIRECT_URI && env.DISCORD_REDIRECT_URI !== callback) throw new Error('Discord redirect must match APP_URL exactly');
  if (!env.DATABASE_URL) throw new Error('DATABASE_URL is required');
  if (stage === 'staging' && (env.RATE_LIMIT_SECRET || '').length < 32) throw new Error('RATE_LIMIT_SECRET must be at least 32 characters for staging');
  const clientId = env.CHATGPT_OAUTH_CLIENT_ID, redirectUrl = env.CHATGPT_OAUTH_REDIRECT_URI;
  const useChatGPT = Boolean(clientId || redirectUrl);
  if (useChatGPT && (!/^[a-zA-Z0-9_-]{8,128}$/.test(clientId || '') ||
      !/^https:\/\/chatgpt\.com\/(?:connector_platform_oauth_redirect|connector\/oauth\/[a-zA-Z0-9_-]{1,128})$/.test(redirectUrl || ''))) {
    throw new Error('Configure the ChatGPT OAuth client and its exact official redirect URI');
  }
  return {
    authMode:fixtureAuth ? 'legacy' : 'privy', privy:privyService(env),
    chatgpt:useChatGPT ? {clientId,redirectUrl} : null,
    stage, appOrigin:origin.origin, secureCookies:origin.protocol === 'https:', databaseUrl:env.DATABASE_URL,
    port:integer(env.PORT,4000,65535,'PORT'), databaseCa:env.PG_CA_PEM, paymentProvider:provider, arcRpcUrl:rpc.href,
    hourlyIntentLimit:integer(env.HOURLY_INTENT_LIMIT,15,1000,'HOURLY_INTENT_LIMIT'),
    dailyAmountLimitAtomic:integer(env.DAILY_AMOUNT_LIMIT_ATOMIC,200000000,1000000000,'DAILY_AMOUNT_LIMIT_ATOMIC'),
    rateLimitSecret:env.RATE_LIMIT_SECRET || randomBytes(32).toString('hex'),
    discordEnabled, discordClientId:discord[0], discordClientSecret:discord[1], discordPublicKey:discord[2],
    discordGuildId:discord[3], discordRedirectUri:callback, discordInstallUrl:discordEnabled
      ? 'https://discord.com/oauth2/authorize?' + new URLSearchParams({client_id:discord[0],scope:'applications.commands',integration_type:'0',guild_id:discord[3],disable_guild_select:'true'}) : null,
    // Only the private HTTPS proxy hop in the staging Compose network may supply this address.
    proxyAddress:env.TRUSTED_PROXY_IP || null,
  };
}
