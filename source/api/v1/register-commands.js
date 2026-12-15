import { commands } from './discord.js';
const {DISCORD_CLIENT_ID:app,DISCORD_TEST_GUILD_ID:guild,DISCORD_BOT_TOKEN:token}=process.env;
if (![app,guild].every(s=>typeof s==='string' && /^[1-9]\d{15,19}$/.test(s)) || !token) throw new Error('Supply the test application ID, guild ID and bot token');
const response=await fetch('https://discord.com/api/v10/applications/'+app+'/guilds/'+guild+'/commands',{
  method:'PUT',headers:{Authorization:'Bot '+token,'Content-Type':'application/json'},
  body:JSON.stringify(commands),signal:AbortSignal.timeout(10000),redirect:'error',
});
if (!response.ok) throw new Error('Guild registration returned HTTP '+response.status);
console.log('Registered Rails commands in the configured test guild.');
