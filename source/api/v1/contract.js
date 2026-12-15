import Ajv from 'ajv';
import addFormats from 'ajv-formats';

const text={type:'string'}, bool={type:'boolean'}, uuid={type:'string',format:'uuid'}, time={type:'string',format:'date-time'};
const address={type:'string',pattern:'^0x[0-9a-fA-F]{40}$'}, hash={type:'string',pattern:'^0x[0-9a-fA-F]{64}$'};
const units={type:'string',pattern:'^[0-9]+$'}, amount={type:'string',pattern:'^(0|[1-9][0-9]{0,2})(\\.[0-9]{1,6})?$'};
const discordId={type:'string',pattern:'^[0-9]{1,20}$'}, provider={enum:['mock','arc-testnet']};
const username={type:'string',pattern:'^[a-z][a-z0-9_]{2,23}$'}, usernameInput={type:'string',maxLength:25};
const source={enum:['web','discord','chatgpt']};

const signature={type:'string',pattern:'^0x[0-9a-fA-F]{130}$'}, password={type:'string',maxLength:128};
const ref=name=>({$ref:'#/components/schemas/'+name});
const maybe=schema=>({anyOf:[schema,{type:'null'}]});
const list=items=>({type:'array',items});
const obj=(properties,required=Object.keys(properties))=>({type:'object',properties,required,additionalProperties:false});
const walletProof=obj({signature,expires:time});
const envelope=(key,schema)=>obj({[key]:schema});
const direction={enum:['sent','received']}, chain={const:5042002}, currency={const:'USDC'};
const email={type:'string',format:'email'}, recovery={type:'string',pattern:'^[A-Za-z0-9_-]{43}$'};
const statuses=['AWAITING_AUTHORIZATION','AUTHORIZED','SUBMITTED','PROCESSING','SETTLED','CANCELLED','EXPIRED','FAILED','REQUIRES_REVIEW','REORG_DETECTED','RECONCILIATION_REQUIRED'];
const components={
  User:obj({id:uuid,email:maybe(email),displayName:text,username:maybe(username),status:{enum:['active','suspended','deleted']}}),
  Identity:obj({id:uuid,source:{enum:['rails','privy','github-gist']},platform:{enum:['discord','twitter','google','github','telegram']},externalUserId:text,username:maybe(text),status:text,verifiedAt:time}),
  Wallet:obj({id:uuid,address,network:{const:'arc-testnet'},isDefault:bool,status:text,verifiedAt:time}),
  Session:obj({id:uuid,current:bool,createdAt:time,lastSeenAt:time,expiresAt:time}),
  TransactionPayload:obj({from:address,to:address,data:{type:'string',pattern:'^0x[0-9a-f]+$'},value:{const:'0x0'},chainId:{const:'0x4cef52'},nonce:{type:'string',pattern:'^0x[0-9a-f]+$'}}),
  Intent:obj({id:uuid,status:{enum:statuses},provider,simulation:bool,currency,network:{enum:['simulation','arc-testnet']},
    chainId:chain,assetReference:address,amount,amountAtomic:units,feeAtomic:{const:'0'},totalAmountAtomic:units,
    estimatedNetworkFeeWei:maybe(units),senderAddress:address,recipientAddress:address,recipientDiscordId:maybe(discordId),senderDiscordId:maybe(discordId),
    senderUsername:maybe(username),recipientUsername:maybe(username),source,recipientKind:{enum:['wallet','username','discord']},
    direction,expiresAt:time,createdAt:time,authorizedAt:maybe(time),settledAt:maybe(time),authorizationMessage:maybe(text),
    transaction:maybe(ref('TransactionPayload')),transactionNonceBinding:maybe(text),transactionHash:maybe(hash),reference:maybe(text)}),
  PaymentRequest:obj({id:uuid,amount,currency,provider,status:{enum:['OPEN','DECLINED','EXPIRED','ACCEPTED']},direction,
    requesterDiscordId:maybe(discordId),targetDiscordId:maybe(discordId),requesterUsername:maybe(username),targetUsername:maybe(username),source,expiresAt:time,createdAt:time}),
  Error:obj({error:text,requestId:uuid},['error']),
  Receipt:envelope('intent',ref('Intent')), Request:envelope('request',ref('PaymentRequest')),
};
const appUrl=obj({url:{type:'string',format:'uri'}}), user=envelope('user',ref('User'));
const recovered=obj({user:ref('User'),recoveryCode:recovery});
const keyHeader={name:'Idempotency-Key',in:'header',required:true,schema:uuid};
const dates={limit:{type:'integer',minimum:1,maximum:100,default:25},offset:{type:'integer',minimum:0,maximum:999999,default:0}};
const page=Object.entries(dates).map(([name,schema])=>({name,in:'query',schema}));
const json=schema=>({'application/json':{schema}});
const paths={};
function route(method,path,summary,success,{body,status=[200],publicRoute=false,parameters=[],security}={}) {
  const input=path.includes('{id}')?[{name:'id',in:'path',required:true,schema:uuid},...parameters]:parameters;
  const isBrowserWrite=method!=='get' && !path.startsWith('/integrations/');
  const op={summary, security:security ?? (publicRoute?[]:[{session:[]},{privy:[]}]),responses:{}};
  if(input.length || isBrowserWrite) op.parameters=[...input,...(isBrowserWrite?[{name:'Origin',in:'header',required:true,schema:{type:'string',format:'uri'},description:'Exact Rails web origin'}]:[])];
  if(body) op.requestBody={required:true,content:json(body)};
  for(const code of status) op.responses[code]={description:code===204?'No content':code===303?'Return to Rails dashboard':'Success',...(success?{content:json(success)}:{})};
  op.responses.default={description:'Request rejected or service unavailable',content:json(ref('Error'))};
  (paths[path]??={})[method]=op;
}
route('get','/auth/settings','Public identity configuration',obj({mode:{enum:['legacy','privy']},appId:maybe(text),platforms:list(text)}),{publicRoute:true});
const bearer=[{privy:[]}];
route('post','/identities/github/challenge','Issue a GitHub gist ownership challenge',obj({code:text}),{body:obj({}),security:bearer});
route('post','/identities/github/verify','Confirm the gist owner',null,{body:obj({gistId:text}),status:[204],security:bearer});
route('post','/auth/privy','Open the verified Privy session',user,{body:obj({previousPassword:password},[]),security:bearer});
route('post','/identities/privy/sync','Refresh verified Privy connections',user,{body:obj({linkToken:recovery},[]),security:bearer});
route('post','/auth/confirmation','Prepare an account action for wallet confirmation',obj({message:text,expires:text}),{body:obj({action:text}),security:bearer});
route('get','/health','API process health',obj({ok:bool}),{publicRoute:true});
route('get','/ready','Database and worker heartbeat',obj({ready:bool}),{publicRoute:true,status:[200,503]});
route('get','/config','Development capabilities',obj({discordEnabled:bool,discordLinkEnabled:bool,discordInstallUrl:maybe(text),providers:list(provider),chainId:chain}),{publicRoute:true});
route('post','/auth/register','Register and issue single-use recovery code',recovered,{body:obj({email,password,displayName:text},['email','password']),publicRoute:true,status:[201]});
route('post','/auth/login','Open a password session',user,{body:obj({email,password}),publicRoute:true});
route('post','/auth/recover','Replace credentials with a saved recovery code',recovered,{body:obj({email,recoveryCode:recovery,newPassword:password}),publicRoute:true});
route('post','/auth/discord','Begin sign-in with an already linked Discord identity',appUrl,{body:obj({}),publicRoute:true});
route('post','/auth/password','Change password and rotate the session',null,{body:obj({password,newPassword:password}),status:[204]});
route('post','/auth/logout','Revoke current session',null,{body:obj({}),status:[204]});
route('get','/auth/sessions','List active sessions',envelope('sessions',list(ref('Session'))));
route('delete','/auth/sessions/{id}','Revoke a personal session',null,{body:{oneOf:[obj({password}),obj({signature,expires:text})]},status:[204]});
route('get','/users/me','View account profile',user);
route('patch','/users/me','Update display name or claim a Rails username',user,{body:{...obj({displayName:text,username:usernameInput},[]),minProperties:1}});
route('delete','/users/me','Close account and remove identifying profile fields',null,{body:{oneOf:[obj({password}),obj({signature,expires:text})]},status:[204]});
route('get','/identities','List private social connections',envelope('identities',list(ref('Identity'))));
route('post','/identities/discord/connect','Start Discord linking',appUrl,{body:obj({password,linkToken:recovery},['password'])});
route('get','/identities/discord/callback','Complete session-bound OAuth exchange',null,{publicRoute:true,status:[303],parameters:['code','state','error'].map(name=>({name,in:'query',schema:text,required:name==='state'}))});
route('delete','/identities/{id}','Unlink Discord with fresh proof',null,{body:obj({password}),status:[204]});
route('get','/payment-destinations','List active verified destinations',envelope('destinations',list(ref('Wallet'))));
route('post','/payment-destinations/challenge','Issue wallet ownership challenge',obj({challengeId:uuid,message:text,expiresAt:time,chainId:chain}),
  {body:{oneOf:[obj({address,password}),obj({address,signature,expires:time})]}});
route('post','/payment-destinations','Verify a wallet signature',envelope('destination',ref('Wallet')),{body:obj({challengeId:uuid,signature}),status:[201]});
route('post','/payment-destinations/{id}/default','Select verified receiving wallet',envelope('destination',ref('Wallet')),{body:{oneOf:[obj({password}),walletProof]}});
route('delete','/payment-destinations/{id}','Disable a verified wallet',null,{body:{oneOf:[obj({password}),walletProof]},status:[204]});
route('get','/wallet/balance','Read the on-chain Arc Testnet token balance of the default wallet',
  envelope('balance',maybe(obj({address,chainId:chain,currency,amount:text,amountAtomic:units}))));
const inbound=envelope('receipts',list(obj({hash,logIndex:{type:'integer',minimum:0},senderAddress:address,
  recipientAddress:address,amount:text,amountAtomic:units,blockNumber:units,checkedAt:time})));
route('get','/wallet/receipts','List saved inbound Arc receipts',inbound);
route('post','/wallet/receipts','Verify and save a receipt for an owned receiving address',inbound,{body:obj({hash})});
route('get','/notifications','List private payment and request notifications',
  envelope('notifications',list(obj({id:units,kind:text,resourceId:uuid,createdAt:time,readAt:maybe(time)}))));
route('post','/notifications/read','Mark the user’s notifications read',null,{body:obj({}),status:[204]});
route('get','/chatgpt/connection','Read the current user’s read-only ChatGPT connection',
  obj({enabled:bool,connected:bool,expiresAt:maybe(time)}));
route('delete','/chatgpt/connection','Revoke the current ChatGPT connection',null,{body:obj({}),status:[204]});
route('get','/chatgpt/connect/{id}','Review the browser-bound ChatGPT consent request',obj({app:{const:'ChatGPT'},scope:{const:'rails.account.read'}}));
route('post','/chatgpt/connect/{id}','Approve or deny a ChatGPT read-only connection',obj({redirectUrl:{type:'string',format:'uri'}}),{body:obj({approve:bool})});
route('get','/social-starts/{id}','Open an unexpired private handoff',envelope('start',obj({id:uuid,kind:{enum:['send','request']},targetDiscordId:maybe(discordId),expiresAt:time})));
const newCommands=Object.entries({recipientDiscordId:discordId,recipientUsername:usernameInput,startId:uuid})
  .map(([key,schema])=>obj({[key]:schema,amount,provider},[key,'amount']));
route('post','/payment-intents','Create a payment for sender from session',ref('Receipt'),{body:{oneOf:[
  ...newCommands,obj({recipientAddress:address,amount,provider},['recipientAddress','amount']),
  obj({startId:uuid,recipientAddress:address,amount,provider},['startId','recipientAddress','amount']),obj({requestId:uuid}),
]},status:[200,201],parameters:[keyHeader]});
route('get','/payment-intents/{id}','Read reviewed terms and status',ref('Receipt'));
route('get','/payment-intents/{id}/estimate','Estimate network gas for the sender',obj({estimatedNetworkFeeWei:units,feeCurrency:currency,feeDecimals:{const:18}}));
for(const [name,title,body] of [['authorize','Verify independent wallet authorization',obj({signature})],['prepare','Recheck Arc eligibility and reserved nonce',obj({})],['cancel','Cancel current payment',obj({})],['submission','Report wallet hash or complete a simulation',obj({transactionHash:hash},[])]]) {
  route('post','/payment-intents/{id}/'+name,title,ref('Receipt'),{body,status:name==='submission'?[200,202]:[200]});
}
route('post','/payment-requests','Create a private payment request',ref('Request'),{body:{oneOf:newCommands},status:[200,201],parameters:[keyHeader]});
route('get','/payment-requests','List personal requests',envelope('requests',list(ref('PaymentRequest'))),{parameters:page});
route('post','/payment-requests/{id}/decline','Decline an incoming request',ref('Request'),{body:obj({})});
route('get','/transactions','List sent and received payments',envelope('transactions',list(ref('Intent'))),{parameters:page});
route('get','/transactions/{id}','Read a payment as a participant',envelope('transaction',ref('Intent')));
route('get','/security-events','Read recent account activity',envelope('events',list(obj({action:text,createdAt:time}))));
const reply={oneOf:[obj({type:{const:1}}),obj({type:{const:4},data:obj({flags:{const:64},allowed_mentions:obj({parse:{type:'array',maxItems:0}}),content:text})})]};
route('post','/integrations/discord/interactions','Verify original Discord interaction bytes and return a private reply',reply,
  {body:{type:'object',description:'Discord v10 PING or application command envelope, signed over original bytes'},security:[{ed25519:[],timestamp:[]}]});
export const openapi={openapi:'3.1.0',info:{title:'Rails social payments',version:'1.0.0'},servers:[{url:'/api/v1'}],paths,
  components:{schemas:components,securitySchemes:{privy:{type:'http',scheme:'bearer'},session:{type:'apiKey',in:'cookie',name:'__Host-rails_session',description:'Local loopback HTTP uses rails_session.'},
  ed25519:{type:'apiKey',in:'header',name:'X-Signature-Ed25519'},timestamp:{type:'apiKey',in:'header',name:'X-Signature-Timestamp'}}}};

const ajv=addFormats(new Ajv({strict:true,addUsedSchema:false}));
const schemaId='urn:rails:contract';
const link=schema=>JSON.parse(JSON.stringify(schema).replaceAll('#/components/schemas/',schemaId+'#/$defs/'));
ajv.addSchema({$id:schemaId,$defs:link(components)});
const checks=new Map();
for(const [path,methods] of Object.entries(paths)) {
  for(const [method,op] of Object.entries(methods)) {
    const success=new Map();
    for(const [code,response] of Object.entries(op.responses)) {
      const schema=response.content?.['application/json'].schema;
      if(schema && code!=='default') success.set(Number(code),ajv.compile(link(schema)));
    }
    checks.set(method.toUpperCase()+' '+path,success);
  }
}
const errorShape=ajv.compile(link(ref('Error')));
export function contractResponses(req,res,next) {
  const base=res.json.bind(res);
  res.json=value=>{
    // Express resolves the route before the handler serializes the response.
    const path=req.route?.path?.replace(/^\/api\/v1\//,'/').replace(/:id\b/g,'{id}');
    const method=req.method==='HEAD'?'GET':req.method;
    const rule=checks.get(method+' '+path);
    const verify=rule?.get(res.statusCode) ?? (res.statusCode>=400?errorShape:null);
    if (!verify || !verify(JSON.parse(JSON.stringify(value)))) throw Error('Unexpected API response shape');
    return base(value);
  };
  next();
}
