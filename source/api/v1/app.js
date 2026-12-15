import express from 'express';
import helmet from 'helmet';
import { createHmac, randomUUID } from 'node:crypto';
import { createIdentityRouter, requireSession } from './identity.js';
import { createPaymentRouter } from './payments.js';
import { interactionHandler, socialStartHandler } from './discord.js';
import { audit, consumeLimit, httpError } from './shared.js';
import { contractResponses, openapi } from './contract.js';
import { registerChatGPTAccount, registerChatGPTProtocol } from './chatgpt.js';

export function createApp(deps) {
  const {pool,config}=deps;
  const app=express();
  app.disable('x-powered-by');
  if (config.proxyAddress) app.set('trust proxy',ip => ip.replace(/^::ffff:/,'')===config.proxyAddress);
  app.use(helmet({referrerPolicy:{policy:'no-referrer'}}));
  app.use((req,res,next) => {
    req.correlationId=randomUUID();
    res.set({'X-Request-Id':req.correlationId,'Cache-Control':'no-store'});
    next();
  });
  app.get('/api/v1/openapi.json',(_req,res) => res.json(openapi));
  registerChatGPTProtocol(app,deps);
  app.use(contractResponses);
  app.get('/api/v1/health',(_req,res) => res.json({ok:true}));
  app.get('/api/v1/ready',async (_req,res) => {
    try {
      const {rows}=await pool.query("SELECT updated_at > now()-interval '2 minutes' AS worker FROM rails_worker WHERE singleton");
      if (!rows[0]?.worker) throw Error();
      res.json({ready:true});
    } catch { res.status(503).json({ready:false}); }
  });
  const api=express.Router();
  app.use('/api/v1',api);
  api.use(interactionHandler(deps));
  api.use(async (req,res,next) => {
    const auth = /^\/auth\/(register|login|recover|discord|privy)\/?$/i.test(req.path);
    const label = auth?'auth':'api';
    const key=createHmac('sha256',config.rateLimitSecret).update(req.ip || req.socket.remoteAddress || 'unknown').digest('hex');
    if (!await consumeLimit(pool,label+'/'+key,auth?24:240,60)) {
      res.set('Retry-After','60');
      throw httpError(429,'Too many requests. Please wait one minute.');
    }
    next();
  });
  api.use((req,_res,next) => {
    if (!['GET','HEAD','OPTIONS'].includes(req.method)) {
      if (req.headers.origin !== config.appOrigin) throw httpError(403,'Request origin was rejected.');
      if (!req.is('application/json')) throw httpError(415,'Send an application/json request.');
    }
    next();
  });
  api.use(express.json({limit:'24kb',strict:true,inflate:false}));
  registerChatGPTAccount(api,deps);
  api.get('/config',async (_req,res) => res.json({discordEnabled:config.discordEnabled,discordInstallUrl:config.discordInstallUrl,
    discordLinkEnabled:config.authMode==='privy' ? Boolean((await config.privy?.platforms().catch(()=>[]))?.includes('discord')) : Boolean(config.discordEnabled),
    providers:config.paymentProvider === 'arc-testnet' ? ['mock','arc-testnet']:['mock'],chainId:5042002}));
  api.get('/security-events',requireSession(deps),async (req,res) => {
    const {rows}=await pool.query('SELECT action,created_at AS "createdAt" FROM rails_audit WHERE actor_id=$1 ORDER BY id DESC LIMIT 40',[req.auth.userId]);
    res.json({events:rows});
  });
  api.use(socialStartHandler(deps));
  api.use(createIdentityRouter(deps));
  api.use(createPaymentRouter(deps));
  app.use((_req,res) => res.status(404).json({error:'Page not found.'}));
  // Only domain errors marked for the browser are returned verbatim. Do not log raw exception messages.
  app.use(async (err,req,res,next) => {
    if (res.headersSent) return next(err);
    const candidate=Number(err.status);
    const status=Number.isInteger(candidate) && candidate >= 400 && candidate <= 599 ? candidate:500;
    const message=err.type === 'entity.parse.failed'?'Invalid JSON.':err.type === 'entity.too.large'?'Request too large.':
      err.expose === true && !err.type ? err.message : status < 500?'Request rejected.':'Service temporarily unavailable.';
    if ([401,403,429].includes(status) && req.method !== 'GET' && !req.securityEventRecorded) {
      // Group repeated denials into an alert in the worker. Never include bodies or URLs.
      if (status !== 429 || await consumeLimit(pool,'rate-alert',5,60).catch(()=>false)) {
        await audit(pool,req.auth?.userId,'http.denied_'+status,null,req.correlationId).catch(() => {});
      }
    }
    if (status >= 500) console.error(JSON.stringify({event:'request_failed',status,correlationId:req.correlationId}));
    res.status(status).json({error:message,requestId:req.correlationId});
  });
  return app;
}
