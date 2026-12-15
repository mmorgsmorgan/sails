import { createHash, createHmac, randomUUID } from 'node:crypto';
import express from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { accountBalance } from './account-money.js';
import { cookieName, digest, fail, fields, lockSession, newToken, readCookie, requireSession, validId, validToken, writeCookie } from './identity-security.js';
import { first, project } from './payment-engine.js';
import { paymentProviders } from './payment-providers.js';
import { audit, consumeLimit, transaction } from './shared.js';

const path = '/api/v1/chatgpt';
const scope = 'rails.account.read';
const resourcePath = '/.well-known/oauth-protected-resource';
const metadataPath = '/.well-known/oauth-authorization-server';
const cookiePurpose = 'chatgpt';
const noInput = { type:'object', properties:{}, additionalProperties:false };
const read = [{ type:'oauth2', scopes:[scope] }];
const names = {
  get_balance:'Read the test USDC balance of your designated Arc Testnet receiving wallet.',
  get_payment_status:'Check the status of one test payment you sent or received.',
  get_transaction_history:'Read up to ten of your latest Rails test payments.',
  open_rails_guide:'Open the Rails guide for preparing and reviewing a payment independently on Rails.',
};
const descriptors = Object.entries(names).map(([name,description]) => ({
  name, description,
  inputSchema:name==='get_payment_status' ? {
    type:'object', properties:{payment_id:{type:'string',format:'uuid'}}, required:['payment_id'], additionalProperties:false,
  } : noInput,
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
  securitySchemes:read, _meta:{securitySchemes:read},
}));

const resource = config => config.appOrigin + path + '/mcp';
const metadata = config => config.appOrigin + resourcePath;
const browserDigest = (req,config) => {
  const raw = readCookie(req,cookieName(config,cookiePurpose));
  return raw ? digest(raw) : null;
};
const projection = (row,actor,origin) => {
  const payment = project(row,actor,origin);
  const { id,status,amount,currency,direction,source,simulation,createdAt } = payment;
  return { id,status,amount,currency,direction,source,simulation,createdAt };
};

async function readTool(name, args, db, arc, config, user) {
  if (!Object.hasOwn(names,name) || !args || typeof args !== 'object' || Array.isArray(args))
    throw fail(400,'Unknown Rails tool.');
  if (name === 'get_payment_status') {
    if (Object.keys(args).length!==1 || !validId(args.payment_id)) throw fail(400,'Supply a Rails payment ID.');
    const row = await first(db,'SELECT * FROM rails_payments WHERE id=$1 AND (sender_id=$2 OR recipient_id=$2)',[args.payment_id,user]);
    if (!row) throw fail(404,'Payment unavailable.');
    return {payment:projection(row,user,config.appOrigin)};
  }
  if (Object.keys(args).length) throw fail(400,'This tool takes no arguments.');
  if (name === 'get_balance') {
    const balance = await accountBalance(db,arc,user);
    return {balance:balance ? {amount:balance.amount,currency:'USDC',network:'Arc Testnet'} : null};
  }
  if (name === 'get_transaction_history') {
    const { rows } = await db.query(`SELECT * FROM rails_payments WHERE sender_id=$1 OR recipient_id=$1
      ORDER BY created_at DESC,id DESC LIMIT 10`,[user]);
    return {payments:rows.map(row => projection(row,user,config.appOrigin))};
  }
  return {guide:config.appOrigin + '/docs', instructions:'Open the Rails guide. Enter any payment details and review them on Rails.'};
}

export function registerChatGPTProtocol(app, {pool,config,rpcClient}) {
  const client = config.chatgpt;
  if (!client) return;
  const arc = paymentProviders(config,rpcClient)['arc-testnet'];
  const resourceUrl = resource(config);
  const rate = async (req,group,limit) => {
    const key = createHmac('sha256',config.rateLimitSecret).update(req.ip || 'unknown').digest('hex');
    return consumeLimit(pool,'chatgpt/'+group+'/'+key,limit,60);
  };
  const protectedResource = (_req,res) => res.json({resource:resourceUrl,authorization_servers:[config.appOrigin],
    scopes_supported:[scope],bearer_methods_supported:['header'],resource_documentation:config.appOrigin+'/docs'});
  app.get([resourcePath,resourcePath+path+'/mcp'],protectedResource);
  app.get(metadataPath,(_req,res) => res.json({
    issuer:config.appOrigin, authorization_endpoint:config.appOrigin+path+'/authorize',token_endpoint:config.appOrigin+path+'/token',
    response_types_supported:['code'],grant_types_supported:['authorization_code'],code_challenge_methods_supported:['S256'],
    authorization_response_iss_parameter_supported:true,scopes_supported:[scope],token_endpoint_auth_methods_supported:['none'],
  }));

  app.get(path+'/authorize',async (req,res) => {
    if (!await rate(req,'authorize',24)) throw fail(429,'Try connecting again in a minute.');
    const { client_id,redirect_uri,response_type,state,code_challenge,code_challenge_method,scope: requested,resource: target } = req.query;
    if (client_id!==client.clientId || redirect_uri!==client.redirectUrl || response_type!=='code' || target!==resourceUrl || requested!==scope ||
        code_challenge_method!=='S256' || typeof code_challenge!=='string' || !/^[A-Za-z0-9_-]{43}$/.test(code_challenge) ||
        typeof state!=='string' || state.length<8 || state.length>512 || /[^\x21-\x7e]/.test(state)) throw fail(400,'Invalid ChatGPT authorization request.');
    const id = randomUUID(), browser = newToken();
    await pool.query(`INSERT INTO rails_chatgpt_authorizations(id,client_id,resource,redirect_uri,browser_digest,oauth_state,code_challenge)
      VALUES($1,$2,$3,$4,$5,$6,$7)`,[id,client.clientId,resourceUrl,client.redirectUrl,digest(browser),state,code_challenge]);
    writeCookie(res,config,browser,cookiePurpose,600000);
    res.redirect(303,'/connect/chatgpt?request='+id);
  });

  app.post(path+'/token',express.urlencoded({ extended:false,limit:'4kb',parameterLimit:10,inflate:false }),async (req,res) => {
    if (!await rate(req,'token',60)) return res.status(429).json({error:'temporarily_unavailable'});
    const { grant_type, code, code_verifier, client_id, redirect_uri, resource: target } = req.body ?? {};
    if (grant_type!=='authorization_code' || !validToken(code) || client_id!==client.clientId ||
        redirect_uri!==client.redirectUrl || target!==resourceUrl ||
        typeof code_verifier!=='string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(code_verifier))
      return res.status(400).json({error:'invalid_grant'});
    const access = newToken(), challenge = createHash('sha256').update(code_verifier).digest('base64url');
    const changed = await pool.query(`UPDATE rails_chatgpt_authorizations a SET code_digest=NULL,code_expires_at=NULL,
      access_digest=$6,access_expires_at=clock_timestamp()+interval '1 hour'
      FROM rails_users u,rails_sessions s WHERE a.code_digest=$1 AND a.code_challenge=$2 AND a.client_id=$3 AND a.resource=$4
      AND a.redirect_uri=$5 AND a.code_expires_at>clock_timestamp() AND u.id=a.user_id AND u.status='active'
      AND s.id=a.session_id AND s.user_id=u.id AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`,
    [digest(code),challenge,client.clientId,resourceUrl,client.redirectUrl,digest(access)]);
    if (!changed.rowCount) return res.status(400).json({error:'invalid_grant'});
    res.json({access_token:access,token_type:'Bearer',expires_in:3600,scope});
  });

  app.all(path+'/mcp',express.json({ limit:'16kb',inflate:false }),async (req,res) => {
    if (req.get('origin') && ![config.appOrigin,'https://chatgpt.com'].includes(req.get('origin')))
      throw fail(403,'Unexpected MCP origin.');
    if (req.method !== 'POST') return res.set('Allow','POST').sendStatus(405);
    const token = /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(req.get('authorization') || '')?.[1];
    if (!await rate(req,'mcp',120)) throw fail(429,'Try again in a minute.');
    const grant = token && await first(pool,`SELECT a.user_id FROM rails_chatgpt_authorizations a
      JOIN rails_users u ON u.id=a.user_id JOIN rails_sessions s ON s.id=a.session_id AND s.user_id=u.id
      WHERE a.access_digest=$1 AND a.client_id=$2 AND a.resource=$3 AND a.redirect_uri=$4 AND a.access_expires_at>clock_timestamp()
        AND u.status='active' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`,
    [digest(token),client.clientId,resourceUrl,client.redirectUrl]);
    if (!grant) return res.set('WWW-Authenticate','Bearer resource_metadata="'+metadata(config)+'", scope="'+scope+'"').sendStatus(401);
    if (!await consumeLimit(pool,'chatgpt/user/'+grant.user_id,30,60)) throw fail(429,'Try again in a minute.');
    const server = new Server({name:'rails-testnet',version:'1.0.0'},{capabilities:{tools:{}}});
    server.setRequestHandler(ListToolsRequestSchema,() => ({tools:descriptors}));
    server.setRequestHandler(CallToolRequestSchema,async ({params}) => {
      try {
        const data = await readTool(params.name,params.arguments ?? {},pool,arc,config,grant.user_id);
        return {structuredContent:data,content:[{type:'text',text:JSON.stringify(data)}]};
      } catch (error) {
        return {isError:true,content:[{type:'text',text:error.expose ? error.message : 'Rails could not read that record.'}]};
      }
    });
    const transport = new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
    try {
      await server.connect(transport);
      await transport.handleRequest(req,res,req.body);
    } finally { await server.close(); }
  });
}

export function registerChatGPTAccount(router,deps) {
  const { pool,config } = deps, enabled = Boolean(config.chatgpt);
  const session = requireSession(deps);
  router.get('/chatgpt/connection',session,async (req,res) => {
    const row = enabled && await first(pool,`SELECT a.access_expires_at FROM rails_chatgpt_authorizations a
      JOIN rails_sessions s ON s.id=a.session_id WHERE a.user_id=$1 AND a.client_id=$2 AND a.resource=$3 AND a.redirect_uri=$4
        AND a.access_expires_at>now() AND s.revoked_at IS NULL AND s.expires_at>now()`,
    [req.auth.userId,config.chatgpt.clientId,resource(config),config.chatgpt.redirectUrl]);
    res.json({ enabled, connected:Boolean(row), expiresAt:row?.access_expires_at ?? null });
  });
  router.delete('/chatgpt/connection',session,async (req,res) => {
    fields(req.body,[]);
    await transaction(pool,async db => {
      await lockSession(db,req.auth);
      const removed = await db.query('DELETE FROM rails_chatgpt_authorizations WHERE user_id=$1',[req.auth.userId]);
      if (removed.rowCount) await audit(db,req.auth.userId,'chatgpt.disconnected',null,req.correlationId);
    });
    res.sendStatus(204);
  });
  if (!enabled) return;
  const lookup = async (db,req,lock=false) => {
    const browser = browserDigest(req,config);
    const {id} = req.params;
    if (!browser || !validId(id)) throw fail(404,'This connection request is unavailable.');
    const row = await first(db,`SELECT id,oauth_state FROM rails_chatgpt_authorizations WHERE id=$1 AND browser_digest=$2
      AND client_id=$3 AND resource=$4 AND redirect_uri=$5 AND user_id IS NULL AND request_expires_at>clock_timestamp()
      ${lock?'FOR UPDATE':''}`,[id,browser,config.chatgpt.clientId,resource(config),config.chatgpt.redirectUrl]);
    if (!row) throw fail(404,'This connection request is unavailable.');
    return row;
  };
  router.get('/chatgpt/connect/:id',session,async (req,res) => {
    await lookup(pool,req);
    res.json({app:'ChatGPT',scope});
  });
  router.post('/chatgpt/connect/:id',session,async (req,res) => {
    const {approve} = fields(req.body,['approve']);
    if (typeof approve !== 'boolean') throw fail(400,'Choose whether to connect ChatGPT.');
    const redirect = new URL(config.chatgpt.redirectUrl);
    const code = await transaction(pool,async db => {
      await lockSession(db,req.auth);
      const row = await lookup(db,req,true);
      redirect.searchParams.set('state',row.oauth_state);
      redirect.searchParams.set('iss',config.appOrigin);
      if (!approve) {
        await db.query('DELETE FROM rails_chatgpt_authorizations WHERE id=$1',[row.id]);
        return null;
      }
      const authorization = newToken();
      await db.query('DELETE FROM rails_chatgpt_authorizations WHERE user_id=$1',[req.auth.userId]);
      await db.query(`UPDATE rails_chatgpt_authorizations SET user_id=$2,session_id=$3,code_digest=$4,
        code_expires_at=clock_timestamp()+interval '90 seconds' WHERE id=$1`,[row.id,req.auth.userId,req.auth.sessionId,digest(authorization)]);
      await audit(db,req.auth.userId,'chatgpt.connected',row.id,req.correlationId);
      return authorization;
    });
    if (code) redirect.searchParams.set('code',code);
    else redirect.searchParams.set('error','access_denied');
    writeCookie(res,config,null,cookiePurpose);
    res.json({redirectUrl:redirect.href});
  });
}
