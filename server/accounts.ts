import { Router, type Request, type Response } from 'express';
import { timingSafeEqual, randomBytes } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { buildAuthUrl } from './meli.js';
import { createCompactToken, verifyCompactToken, encryptToString, decryptFromString } from './crypto.js';

const env = process.env;
const table = 'meli_tokens';
const api = 'https://api.mercadolibre.com';
const cookie = 'mt_oauth';
const buyerCookie = 'mt_test_buyer';
const opts = { httpOnly: true, sameSite: 'lax' as const, path: '/', secure: env.NODE_ENV === 'production' || !!env.VERCEL };
function required(value?: string) {
  if (!value?.trim()) throw new Error('Configuration missing');
  return value.trim();
}
export function classify(key='') {
  if(key.startsWith('sb_publishable_'))return 'public';
  if(key.startsWith('sb_secret_'))return 'server';
  try {
    const role=JSON.parse(Buffer.from(key.split('.')[1],'base64url').toString()).role;
    if(role==='anon')return 'public';
    if(role==='service_role')return 'server';
  } catch {}
  return 'unknown';
}
function keys(){
  const browser=[env.SUPABASE_PUBLISHABLE_KEY,env.SUPABASE_ANON_KEY,env.VITE_SUPABASE_ANON_KEY,
    env.SUPABASE_PUBLIC_KEY,env.SUPABASE_KEY].find(k=>classify(k)==='public');
  const server=[env.SUPABASE_SECRET_KEY,env.SUPABASE_SERVICE_ROLE_KEY,env.SUPABASE_KEY].find(k=>classify(k)==='server');
  return {browser,server};
}
function db() {
  return createClient(required(env.SUPABASE_URL), required(keys().server),
    { auth: { persistSession: false, autoRefreshToken: false } });
}
type DB = ReturnType<typeof db>;
type Seller = {user_id:number; supabase_user_id:string; access_token:string; refresh_token:string;
  expires_at:string; telefono:string|null; active:boolean; refresh_until:string|null};
function redirectUri() {
  return new URL('/auth/callback',required(env.APP_URL)).href;
}
function route(fn:(req:Request,res:Response)=>Promise<unknown>) {
  return (req:Request,res:Response) => {
    res.set('Cache-Control','no-store');
    void fn(req,res).catch(() => {
      if (!res.headersSent) res.status(502).json({error:'No se pudo completar la operación. Revisá la conexión y la configuración.'});
    });
  };
}

async function request(path:string, init:RequestInit) {
  const response = await fetch(api+path,{...init,signal:AbortSignal.timeout(10000),redirect:'error'});
  if(!response.ok) throw new Error('Mercado Libre no disponible');
  return response.status===204 ? {} : response.json();
}
function bearer(token:string) {
  return {headers:{Authorization:'Bearer '+required(token)}};
}
async function exchange(params:Record<string,string>) {
  required(env.DB_ENCRYPTION_KEY);
  const t = await request('/oauth/token',{method:'POST',body:new URLSearchParams({
    client_id:required(env.MELI_CLIENT_ID),client_secret:required(env.MELI_CLIENT_SECRET),...params
  })});
  if(!/^[1-9]\d*$/.test(String(t.user_id)) || !Number.isSafeInteger(Number(t.expires_in)) || Number(t.expires_in)<=0)
    throw new Error('Respuesta inválida');
  return {id:String(t.user_id),token:required(t.access_token),fields:{
    access_token:encryptToString(required(t.access_token)),refresh_token:encryptToString(required(t.refresh_token)),
    expires_in:Number(t.expires_in),expires_at:new Date(Date.now()+Number(t.expires_in)*1000).toISOString(),
    updated_at:new Date().toISOString(),refresh_until:null
  }};
}

export async function access(client:DB,row:Seller) {
  required(env.DB_ENCRYPTION_KEY);
  if (!row.supabase_user_id || !row.access_token?.startsWith('enc:gcm:')) throw new Error('Reconectar');
  if(Date.parse(row.expires_at)>Date.now()+120000) return required(decryptFromString(row.access_token));
  if(!row.refresh_token?.startsWith('enc:gcm:') || !row.expires_at) throw new Error('Reconectar');
  // Claim this exact token version across concurrent Vercel requests before spending it.
  const lease = new Date(Date.now()+90000).toISOString();
  const claim = await client.from(table).update({refresh_until:lease})
    .eq('user_id',row.user_id).eq('supabase_user_id',row.supabase_user_id)
    .eq('expires_at',row.expires_at).or('refresh_until.is.null,refresh_until.lt.'+new Date().toISOString())
    .select('refresh_token').single();
  if(claim.error || claim.data?.refresh_token!==row.refresh_token) throw new Error('Renovación ocupada');
  const t = await exchange({grant_type:'refresh_token',refresh_token:required(decryptFromString(row.refresh_token))});
  if(t.id!==String(row.user_id)) throw new Error('Vendedor incorrecto');
  const saved = await client.from(table).update(t.fields).eq('user_id',row.user_id)
    .eq('supabase_user_id',row.supabase_user_id).eq('refresh_until',lease).select('user_id').single();
  if(saved.error || !saved.data) throw new Error('Reconectar');
  return t.token;
}

export const accounts=Router();
accounts.get('/supabase/client-config',(_req,res)=>{
  const {browser,server}=keys();
  const missing=[
    !browser && 'SUPABASE_PUBLISHABLE_KEY', !server && 'SUPABASE_SECRET_KEY',
    ...['SUPABASE_URL','APP_URL','MELI_CLIENT_ID','MELI_CLIENT_SECRET','DB_ENCRYPTION_KEY'].filter(k=>!env[k]?.trim()),
    (env.WORKER_API_KEY||'').length<32 && 'WORKER_API_KEY'
  ].filter(Boolean);
  res.set('Cache-Control','no-store').json({url:env.SUPABASE_URL,key:browser||'',missing,
    isConfigured:Boolean(browser && env.SUPABASE_URL)});

});
function member(fn:(req:Request,res:Response,client:DB,id:string)=>Promise<unknown>) {
  return route(async(req,res)=>{
    const token=req.get('authorization')?.match(/^Bearer (\S+)$/i)?.[1];
    if(!token)return res.sendStatus(401);
    const client=db();
    const {data,error}=await client.auth.getUser(token);
    if(error || !data.user)return res.status(401).json({error:'Volvé a iniciar sesión.'});
    return fn(req,res,client,data.user.id);
  });
}
accounts.post('/auth/start',member(async(_req,res,_db,owner)=>{
  required(env.DB_ENCRYPTION_KEY);
  required(env.MELI_CLIENT_SECRET);
  const state=randomBytes(32).toString('hex');
  const url=buildAuthUrl({state,redirectUri:redirectUri(),clientId:required(env.MELI_CLIENT_ID),country:env.MELI_COUNTRY});
  res.cookie(cookie,createCompactToken({state,owner}),{...opts,maxAge:600000}).json({url});
}));

export const callback=route(async(req,res)=>{
  const fail=()=>res.redirect('/admin?meli=error');
  try {
    required(env.DB_ENCRYPTION_KEY);
    const value=req.headers.cookie?.split(/;\s*/).find(x=>x.startsWith(cookie+'='))?.slice(cookie.length+1);
    const saved=verifyCompactToken<{owner:string;state:string;purpose?:string}>(value||'',600000);
    res.clearCookie(cookie,opts);
    const {code,state}=req.query;
    if(!saved?.owner || !state || saved.state!==state || typeof code!=='string' || !code)return fail();
    const client=db();
    const t=await exchange({grant_type:'authorization_code',code,redirect_uri:redirectUri()});
    if(saved.purpose==='buyer'){
      const seller=await client.from(table).select('user_id').eq('supabase_user_id',saved.owner).maybeSingle();
      if(seller.error || !seller.data || String(seller.data.user_id)===t.id)return res.redirect('/admin?buyer_test=wrong_account');
      res.cookie(buyerCookie,createCompactToken({owner:saved.owner,buyer:t.id,token:t.token}),{...opts,maxAge:600000});
      return res.redirect('/admin?buyer_test=ok');
    }
    const me=await request('/users/me',bearer(t.token));
    if(String(me.id)!==t.id)return fail();
    const old=await client.from(table).select('supabase_user_id').eq('user_id',t.id).maybeSingle();
    if(old.error || (old.data?.supabase_user_id && old.data.supabase_user_id!==saved.owner))return fail();
    const fields={...t.fields,supabase_user_id:saved.owner,nickname:me.nickname,email:me.email||null,
      pais:(env.MELI_COUNTRY||'ar').toUpperCase(),...(!old.data?.supabase_user_id?{active:false,telefono:null}:{})};
    // Never blindly overwrite an existing association or inherit a legacy destination.
    const update=()=>client.from(table).update(fields).eq('user_id',t.id);
    const query=!old.data ? client.from(table).insert({...fields,user_id:t.id}) :
      old.data.supabase_user_id ? update().eq('supabase_user_id',saved.owner) : update().is('supabase_user_id',null);
    const result=await query.select('user_id').single();
    if(result.error || !result.data)return fail();
    return res.redirect('/admin?meli=ok');
  } catch {return fail();}
});

accounts.get('/user/profile',member(async(_req,res,client,id)=>{
  const {data,error}=await client.from(table).select('user_id,nickname,email,pais,telefono,active')
    .eq('supabase_user_id',id).maybeSingle();
  if(error) throw error;
  if(!data)return res.json({connected:false,user:null});
  const {nickname,email,telefono,active}=data;
  res.json({connected:true,user:{userId:data.user_id,nickname,email,telefono,active,
    country:data.pais||'AR',siteId:data.pais==='AR'?'MLA':data.pais,status:'connected',isReady:!!telefono}});
}));
accounts.post(['/user/phone','/user/active'],member(async(req,res,client,id)=>{
  const {meliUserId,telefono,active}=req.body;
  const phone=req.path.toLowerCase().replace(/\/$/,'').endsWith('/phone');
  const clean=typeof telefono==='string'?telefono.replace(/[\s()-]/g,''):'';
  if(!meliUserId || (phone ? !/^\+?[1-9]\d{7,14}$/.test(clean):typeof active!=='boolean'))
    return res.status(400).json({error:'Revisá los datos y el código de país.'});
  const query=client.from(table).update({updated_at:new Date().toISOString(),
    ...(phone?{telefono:clean,active:false}:{active})}).eq('supabase_user_id',id).eq('user_id',meliUserId);
  if(!phone && active)query.not('telefono','is',null);
  const {data,error}=await query.select('telefono,active').single();
  if(error || !data)return res.status(409).json({error:'No se pudo guardar. Revisá tu cuenta y el teléfono.'});
  res.json({success:true,...data});
}));
accounts.post('/user/disconnect-and-delete',member(async(req,res,client,id)=>{
  const {data,error}=await client.from(table).select('*').eq('supabase_user_id',id).eq('user_id',req.body.meliUserId).single();
  if(error || !data)return res.sendStatus(403);
  const token=await access(client,data as Seller);
  const revoke=await fetch(api+'/users/'+data.user_id+'/applications/'+required(env.MELI_CLIENT_ID),
    {method:'DELETE',...bearer(token),signal:AbortSignal.timeout(10000)});
  if(!revoke.ok && revoke.status!==404)throw Error();
  const gone=await client.from(table).delete().eq('supabase_user_id',id).eq('user_id',data.user_id).select('user_id').single();
  if(gone.error || !gone.data)throw Error();
  const deleted=await client.auth.admin.deleteUser(id);
  if(deleted.error)throw deleted.error;
  res.json({success:true});
}));

accounts.post('/internal/questions',route(async(req,res)=>{
  const key=env.WORKER_API_KEY;
  if(!key || key.length<32)return res.sendStatus(503);
  const actual=Buffer.from(req.get('authorization')||''), expected=Buffer.from('Bearer '+key);
  if(actual.length!==expected.length || !timingSafeEqual(actual,expected))return res.sendStatus(401);
  const client=db();
  const sellers=client.from(table).select('*').eq('active',true).not('supabase_user_id','is',null).not('telefono','is',null);
  if(req.body?.sellerId) sellers.eq('user_id',req.body.sellerId);
  const {data,error}=await sellers;
  if(error || !data)throw Error();
  const questions=[],failed=[];
  for(const row of data as Seller[]){
    try{
      const auth=bearer(await access(client,row));
      const me=await request('/users/me',auth);
      if(String(me.id)!==String(row.user_id))throw Error();
      const pending=new Map<string,any>();
      let offset=0;
      for(let index=0;index<10;index++){
        const page=await request('/my/received_questions/search?status=UNANSWERED&api_version=4&sort_fields=date_created&sort_types=DESC&limit=50&offset='+offset,auth);
        if(!Array.isArray(page.questions)||page.questions.some((q:any)=>String(q.seller_id)!==String(row.user_id)))throw Error();
        const size=pending.size;
        for(const q of page.questions)pending.set(String(q.id),q);
        offset+=page.questions.length;
        const total=Number(page.total ?? page.paging?.total ?? offset);
        if(offset>=total)break;
        if(size===pending.size || index===9){failed.push(row.user_id);break;}
      }
      const current=await client.from(table).select('telefono').eq('user_id',row.user_id)
        .eq('supabase_user_id',row.supabase_user_id).eq('active',true).single();
      if(current.error||!current.data?.telefono||current.data.telefono!==row.telefono)throw Error();
      for(const q of pending.values())if(q.status==='UNANSWERED' && q.id)
        questions.push({sellerId:row.user_id,telefono:row.telefono,questionId:q.id,itemId:q.item_id,text:q.text});
    }catch{failed.push(row.user_id);}
  }
  res.json({questions,failed});
}));

accounts.post('/test-buyer/start',member(async(_req,res,client,owner)=>{
  const seller=await client.from(table).select('user_id').eq('supabase_user_id',owner).maybeSingle();
  if(seller.error || !seller.data)return res.status(409).json({error:'Vinculá primero la cuenta vendedora.'});
  const state=randomBytes(32).toString('hex');
  const url=buildAuthUrl({state,redirectUri:redirectUri(),clientId:required(env.MELI_CLIENT_ID),country:env.MELI_COUNTRY});
  res.clearCookie(buyerCookie,opts);
  res.cookie(cookie,createCompactToken({state,owner,purpose:'buyer'}),{...opts,maxAge:600000}).json({url});
}));

accounts.post('/test-buyer/question',member(async(req,res,client,owner)=>{
  const raw=req.headers.cookie?.split(/;\s*/).find(x=>x.startsWith(buyerCookie+'='))?.slice(buyerCookie.length+1);
  const buyer=verifyCompactToken<{owner:string;buyer:string;token:string}>(raw||'',600000);
  if(!buyer || buyer.owner!==owner)return res.status(401).json({error:'Conectá la cuenta compradora de prueba.'});
  const {itemId,text}=req.body||{};
  if(typeof itemId!=='string' || !/^[A-Z]{3}\d+$/.test(itemId) || typeof text!=='string' || !text.trim() || text.length>1000)
    return res.status(400).json({error:'Ingresá el ID de publicación y una pregunta válida.'});
  const seller=await client.from(table).select('user_id').eq('supabase_user_id',owner).maybeSingle();
  if(seller.error || !seller.data || String(seller.data.user_id)===buyer.buyer)return res.sendStatus(403);
  const auth=bearer(buyer.token);
  const me=await request('/users/me',auth);
  const item=await request('/items/'+itemId,auth);
  if(String(me.id)!==buyer.buyer || String(item.seller_id)!==String(seller.data.user_id))return res.status(403).json({error:'La publicación debe pertenecer a tu cuenta vendedora.'});
  const response=await fetch(api+'/questions',{method:'POST',headers:{...auth.headers,'Content-Type':'application/json'},
    body:JSON.stringify({item_id:itemId,text:text.trim()}),signal:AbortSignal.timeout(10000),redirect:'error'});
  if(!response.ok)return res.status(422).json({error:'Mercado Libre rechazó la pregunta (HTTP '+response.status+'). Revisá la publicación y la cuenta compradora.'});
  const question=await response.json();
  if(!question.id)throw Error();
  res.json({id:question.id,status:question.status});
}));
