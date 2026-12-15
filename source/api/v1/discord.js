import { createPublicKey, randomUUID, verify } from 'node:crypto';
import express from 'express';
import { issueDiscordLinkGrant, requireSession } from './identity.js';
import { audit, consumeLimit, httpError, transaction } from './shared.js';

const snowflake = value => typeof value === 'string' && /^[0-9]{16,20}$/.test(value);
const recipient = { type:6, name:'recipient', description:'Select a Discord member', required:true };
export const commands = [
  ['link','Connect your Discord identity to Rails'],
  ['send','Open a private payment on Rails'],
  ['request','Open a payment request on Rails'],
  ['profile','Open your Rails account'], ['history','Open your private Rails history'],
  ['balance','Open your private Rails balance'],
  ['help','See how to use Rails'],
].map(([name,description]) => ({name,description,type:1,...(['send','request'].includes(name)?
  {options:[{...recipient,required:name==='request'}]}:{})}));

export function verifiedInteraction(raw, headers, config, now = Date.now()) {
  const signature = headers['x-signature-ed25519'];
  const ts = headers['x-signature-timestamp'];
  if (!Buffer.isBuffer(raw) || !/^[0-9a-f]{128}$/i.test(signature || '') ||
      !/^\d{10}$/.test(ts || '') || Math.abs(now / 1000 - Number(ts)) > 300) return false;
  const key = createPublicKey({format:'der',type:'spki',
    key:Buffer.from('302a300506032b6570032100'+config.discordPublicKey,'hex')});
  return verify(null,Buffer.concat([Buffer.from(ts,'ascii'),raw]),key,Buffer.from(signature,'hex'));
}

export function normalizeCommand(event, config) {
  if (!event || event.application_id !== config.discordClientId) throw httpError(401,'Invalid interaction.');
  if (event.type === 1) return { kind:'ping' };
  if (event.type !== 2 || !snowflake(event.id) || event.guild_id !== config.discordGuildId ||
      event.member?.user?.bot || !snowflake(event.member?.user?.id) ||
      event.data?.type !== 1 || !commands.some(c => c.name === event.data.name)) throw httpError(400,'Unsupported interaction.');
  const actor = event.member.user.id;
  const kind = event.data.name;
  const options = event.data.options ?? [];
  if (!Array.isArray(options)) throw httpError(400,'Invalid command options.');
  if (!['send','request'].includes(kind)) {
    if (options.length) throw httpError(400,'Unexpected options.');
    return { id:event.id, kind, actor };
  }
  if (kind === 'send' && options.length === 0) return { id:event.id,kind,actor };
  const selected = options[0];
  if (options.length !== 1 || selected?.name !== 'recipient' || selected.type !== 6 || !snowflake(selected.value)) throw httpError(400,'Select one recipient.');
  const user = event.data.resolved?.users?.[selected.value];
  if (selected.value === actor || user?.id !== selected.value || user.bot || user.system) throw httpError(400,'Select another Discord member.');
  return { id:event.id,kind,actor,target:selected.value };
}

const privateReply = content => ({ type:4,data:{flags:64,allowed_mentions:{parse:[]},content} });
async function respond(db, cmd, cfg, correlation) {
  const once = await db.query('INSERT INTO rails_discord_interactions(interaction_id,kind,actor_discord_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING',
    [cmd.id,cmd.kind,cmd.actor]);
  if (!once.rowCount) return privateReply('This command was already handled. Use the original reply or enter a new command.');
  if (!await consumeLimit(db,'discord/'+cmd.actor,8,60)) return privateReply('Please wait a minute before using another command.');
  await db.query('INSERT INTO rails_bot_installations(guild_id) VALUES($1) ON CONFLICT (guild_id) DO UPDATE SET last_seen_at=now()', [cfg.discordGuildId]);
  if (cmd.kind === 'link') {
    const token = await issueDiscordLinkGrant(db,cmd.actor);
    return privateReply('Connect this Discord account on Rails within ten minutes. <'+cfg.appOrigin+'/dashboard?link='+encodeURIComponent(token)+'>');
  }
  if (cmd.kind === 'help') return privateReply('Use /link to connect your account. Select a member with /send or /request. Use /send without a member to open a wallet-address payment on Rails. Only your wallet can authorize a transfer.');
  const privatePage = {history:'/history',profile:'/dashboard',balance:'/receive'}[cmd.kind];
  if (privatePage) return privateReply('Open your private Rails page. <'+cfg.appOrigin+privatePage+'>');
  const {rows} = await db.query(`SELECT i.user_id,i.external_user_id FROM rails_identities i JOIN rails_users u ON u.id=i.user_id
    JOIN rails_destinations d ON d.user_id=u.id AND d.is_default AND d.status='active'
    WHERE i.platform='discord' AND i.status='active' AND i.verified_at IS NOT NULL AND u.status='active'
    AND i.external_user_id=ANY($1::text[])`,[cmd.target?[cmd.actor,cmd.target]:[cmd.actor]]);
  const sender = rows.find(r => r.external_user_id === cmd.actor);
  const target = rows.find(r => r.external_user_id === cmd.target);
  if (!sender || (cmd.target && !target)) return privateReply((cmd.target?'Both members need a connected Discord account and verified wallet. ':'Connect your Discord account and verify a wallet. ')+
    'Open Rails to review setup. <'+cfg.appOrigin+'/dashboard>');
  const {paused}=(await db.query('SELECT paused FROM rails_controls WHERE singleton')).rows[0];
  if (paused) return privateReply('New payments are paused. Please try again later.');
  const id=randomUUID();
  await db.query('INSERT INTO rails_social_starts(id,kind,actor_id,target_id,actor_discord_id,target_discord_id,interaction_id) VALUES($1,$2,$3,$4,$5,$6,$7)',
    [id,cmd.kind,sender.user_id,target?.user_id ?? null,cmd.actor,cmd.target ?? null,cmd.id]);
  await audit(db,sender.user_id,'discord.'+cmd.kind+'_started',id,correlation);
  return privateReply('Continue privately on Rails within ten minutes. <'+cfg.appOrigin+'/'+cmd.kind+'?start='+id+'>');
}

// Mount before the JSON parser so Ed25519 sees exactly the bytes sent by Discord.
export function interactionHandler({pool,config}) {
  const router=express.Router();
  // Bound work before signature verification and database admission. Signed actors
  // have a separate, shared rate limit enforced in the command transaction.
  let windowEnd=0, requests=0, rejections=0;
  router.post('/integrations/discord/interactions',express.raw({type:'application/json',limit:'32kb',inflate:false}),async (req,res) => {
    if (!config.discordEnabled) throw httpError(503,'Discord has not been configured.');
    if (Date.now()>=windowEnd) { windowEnd=Date.now()+10000; requests=0; rejections=0; }
    if (++requests>500) {
      req.securityEventRecorded=true;
      res.set('Retry-After','10');
      throw httpError(429,'Please retry shortly.');
    }
    if (!verifiedInteraction(req.body,req.headers,config)) {
      req.securityEventRecorded=true;
      if (++rejections<=5) await audit(pool,null,'discord.signature_rejected',null,req.correlationId);
      throw httpError(401,'Invalid interaction.');
    }
    let parsed;
    try { parsed=JSON.parse(req.body.toString('utf8')); } catch { throw httpError(400,'Invalid JSON.'); }
    const cmd=normalizeCommand(parsed,config);
    if (cmd.kind === 'ping') return res.json({type:1});
    // When the DB is overloaded, acknowledge within the Discord deadline.
    // No financial authorization occurs here. A lost handoff expires by itself.
    const timer=setTimeout(() => {
      if (!res.headersSent) res.json(privateReply('Rails is busy. Please enter a new command.'));
    },1900);
    try {
      const response=await transaction(pool,async db => {
        await db.query("SET LOCAL statement_timeout='800ms'");
        await db.query("SET LOCAL lock_timeout='350ms'");
        if (res.headersSent) throw httpError(503,'Rails is busy.');
        return respond(db,cmd,config,req.correlationId);
      });
      if (!res.headersSent) res.json(response);
    } catch (e) {
      if (!res.headersSent) throw e;
    } finally { clearTimeout(timer); }
  });
  return router;
}

export function socialStartHandler({pool,config}) {
  const router=express.Router();
  router.get('/social-starts/:id',requireSession({pool,config}),async (req,res) => {
    if (!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(req.params.id)) throw httpError(404,'Link unavailable.');
    const {rows}=await pool.query(`SELECT id,kind,target_discord_id AS "targetDiscordId",expires_at AS "expiresAt"
      FROM rails_social_starts WHERE id=$1 AND actor_id=$2 AND expires_at>now()`,[req.params.id,req.auth.userId]);
    if (!rows.length) throw httpError(404,'Link unavailable or expired.');
    res.json({start:rows[0]});
  });
  return router;
}
