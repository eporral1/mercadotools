import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {randomBytes} from 'node:crypto';
Object.assign(process.env, {SUPABASE_URL:'https://test.invalid', SUPABASE_SERVICE_ROLE_KEY:'sb_secret_test',
  APP_URL:'https://local.invalid',MELI_CLIENT_ID:'123',MELI_CLIENT_SECRET:'test',
  DB_ENCRYPTION_KEY:randomBytes(32).toString('hex'),WORKER_API_KEY:randomBytes(32).toString('hex')});
const {app}=await import('../server/app.ts');
const {decryptFromString}=await import('../server/crypto.ts');
const server=app.listen(0,'127.0.0.1');
await once(server,'listening');
const base='http://127.0.0.1:'+server.address().port;
const real=global.fetch;
const user='00000000-0000-4000-8000-000000000001';
const row={user_id:42,supabase_user_id:null,telefono:'old',active:true};
let rotations=0,tokenId=42;
const json=o=>Response.json(o);
global.fetch=async(input,init={})=>{
  const r=new Request(input,init),u=new URL(r.url),p=u.pathname;
  if(u.hostname==='test.invalid'){
    if(p==='/auth/v1/user')return json({id:user,email:'seller@example.org',app_metadata:{},user_metadata:{}});
    assert.equal(p,'/rest/v1/meli_tokens');
    const match=[...u.searchParams].every(([k,v])=>{
      if(k==='or')return !row.refresh_until;
      if(v==='is.null')return row[k]==null;
      if(v==='not.is.null')return row[k]!=null;
      if(v.startsWith('eq.'))return String(row[k])===v.slice(3);
      return true;
    });
    if(r.method==='PATCH' && match)Object.assign(row,await r.json());
    const rows=match?[row]:[];
    return json(r.headers.get('accept')?.includes('object')?rows[0]||null:rows);
  }
  assert.equal(u.hostname,'api.mercadolibre.com');
  if(p==='/oauth/token'){
    const body=new URLSearchParams(await r.text());
    if(body.get('grant_type')==='refresh_token'){
      assert.equal(body.get('refresh_token'),'r0');rotations++;
    }
    return json({user_id:42,access_token:'a'+rotations,refresh_token:'r'+rotations,expires_in:3600});
  }
  assert.equal(r.headers.get('authorization'),'Bearer a'+rotations);
  if(p==='/users/me')return json({id:tokenId,nickname:'Tienda'});
  assert.equal(p,'/my/received_questions/search');
  return json({total:2,questions:[{id:5+Number(u.searchParams.get('offset')),seller_id:42,text:'Hola',status:'UNANSWERED'}]});
};
const post=(path,body={},key='session')=>real(base+'/api/'+path,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+key},body:JSON.stringify(body)});
const poll=()=>post('internal/questions',{},process.env.WORKER_API_KEY).then(r=>r.json());
test('Vinculación, aislamiento y renovación', async t=>{
  t.after(()=>{global.fetch=real;server.close()});
  assert.equal((await post('auth/start',{},'')).status,401);
  assert.equal((await post('internal/questions')).status,401);
  process.env.SUPABASE_KEY='sb_secret_private';
  const settings=async()=>real(base+'/api/supabase/client-config').then(r=>r.json());
  assert.equal((await settings()).key,'');
  assert.ok((await settings()).missing.includes('SUPABASE_PUBLISHABLE_KEY'));
  process.env.SUPABASE_KEY='sb_publishable_example';
  assert.equal((await settings()).key,'sb_publishable_example');
  assert.deepEqual((await settings()).missing,[]);
  const start=await post('auth/start',{userId:'forged'});
  const cookie=start.headers.get('set-cookie').split(';')[0];
  const state=new URL((await start.json()).url).searchParams.get('state');
  const callback=(value)=>real(base+'/auth/callback?code=example&state='+value,{headers:{cookie},redirect:'manual'}).then(r=>r.headers.get('location'));
  assert.equal(await callback('wrong'),'/admin?meli=error');
  assert.equal(await callback(state),'/admin?meli=ok');
  assert.equal(row.supabase_user_id,user);
  assert.equal(row.active,false);
  assert.equal(row.telefono,null);
  assert.equal(decryptFromString(row.access_token),'a0');
  const profile=await real(base+'/api/user/profile',{headers:{Authorization:'Bearer session'}}).then(r=>r.json());
  assert.equal(profile.user.nickname,'Tienda');
  assert.ok(!JSON.stringify(profile).includes('enc:gcm'));
  row.supabase_user_id='another';
  assert.equal((await post('user/phone',{telefono:'541111111111',meliUserId:42})).status,409);
  assert.equal(row.telefono,null);
  assert.equal(await callback(state),'/admin?meli=error');
  row.supabase_user_id=user;
  assert.equal((await post('user/phone',{telefono:'541111111111',meliUserId:42})).status,200);
  assert.deepEqual((await poll()).questions,[]);
  assert.equal((await post('user/active',{active:true,meliUserId:42})).status,200);
  const data=await poll();
  assert.equal(data.questions.length,2);
  assert.ok(!JSON.stringify(data).includes('enc:gcm'));
  assert.equal(rotations,0);
  row.expires_at=new Date(0).toISOString();
  await Promise.all([poll(),poll()]);
  assert.equal(rotations,1);
  assert.equal(decryptFromString(row.refresh_token),'r1');
  assert.equal(decryptFromString(row.access_token),'a1');
  tokenId=77;
  assert.deepEqual(await poll(),{failed:[42],questions:[]});
});
