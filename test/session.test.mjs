import {existsSync} from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const bindings = {JWT_SECRET_KEY:'local-test-only',MAIN_USERNAME:'Camille',MAIN_PASSWORD:'student-test',
  PARENTS_PASSWORD:'parent-test',APP_LOGIN_KEY:'native-test'};
const bundle = await build({entryPoints:['src/index.ts'],bundle:true,format:'esm',write:false,platform:'browser'});
async function setup(t,registry=true) {
  const mf = new Miniflare(convertV4MiniflareOptions({modules:true, script:bundle.outputFiles[0].text,
    compatibilityDate:'2026-07-19',bindings,
    durableObjects:registry?{AUTH_STATE:{className:'SessionRegistry',useSQLite:true}}:{}}));
  t.after(()=>mf.dispose());
  const worker = await mf.getWorker();
  const post = (path,body,headers={},host='authentication-client-worker')=>worker.fetch('https://'+host+'/api/'+path,
    {method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
  const login = async (password='parent-test')=> (await post('login',{username:'Camille',password,appKey:bindings.APP_LOGIN_KEY},{},'auth.test')).json();
  return {login,post};
}
test('remembered parent login, single-use renewal and family revocation are consistent across tabs',async t=>{
  const {login,post}=await setup(t);
  const initial = await login();
  assert.equal(initial.role,'parent');
  const {sessionId} = await (await post('session/create',initial)).json();
  assert.ok(sessionId);
  const renewals = await Promise.all([post('renew-jwt',initial),post('renew-jwt',initial)]);
  assert.deepEqual(renewals.map(r=>r.status).sort(),[200,404]);
  const next = await (await post('session/resolve',{sessionId})).json();
  assert.notEqual(next.oneTimeToken,initial.oneTimeToken);
  const check = async token => (await post('session/check',{token})).json();
  const checked=await check(next.jwt);
  assert.equal(checked.payload.role,'parent');
  assert.equal(checked.payload.ip,undefined);
  assert.equal((await post('session/revoke',{sessionId})).status,200);
  assert.equal((await post('session/resolve',{sessionId})).status,404);
  assert.equal((await post('renew-jwt',next)).status,404);
  assert.equal((await check(initial.jwt)).valid,false);
  assert.equal((await check(next.jwt)).valid,false);
});
test('a session reset ends all logins, and public requests cannot invoke registry actions', async t=>{
  const {post,login} = await setup(t);
  const a=await login('student-test'), b=await login();
  assert.equal((await post('session/reset',{}, {},'auth.test')).status,404);
  assert.equal((await (await post('session/check',{token:a.jwt})).json()).valid,true);
  await post('session/reset',{});
  for (const token of [a.jwt,b.jwt]) assert.equal((await (await post('session/check',{token})).json()).valid,false);
});
test('unavailable storage is distinct from expired or missing credentials', async t=>{
  const {post}=await setup(t,false);
  assert.equal((await post('session/resolve',{sessionId:'expired'})).status,503);
});

test('main and auth service bindings enforce account access and D1 preferences together',async t=>{
  const account = '../main-client-worker/src/index.ts';
  if (!existsSync(account)) return t.skip('requires sibling account worker');
  const built = await build({entryPoints:[account],platform:'node',external:['cloudflare:workers'],bundle:true,format:'esm',write:false});
  const common = {modules:true,compatibilityDate:'2026-07-19',compatibilityFlags:['nodejs_compat']};
  const mf = new Miniflare(convertV4MiniflareOptions({workers:[
    {...common,name:'site',script:`export default { fetch(request,env) {
      const headers = new Headers(request.headers);
      headers.set('Origin','https://lumaris.fr.eu.org');
      return env.MAIN.fetch(new Request(request,{headers}));
    }}`,serviceBindings:{MAIN:'main'}},
    {...common,name:'main',script:built.outputFiles[0].text,serviceBindings:{AUTH_CLIENT_WORKER:'auth',MEGA_CLIENT:async req=>new Response(new Uint8Array([0,255,1]))},d1Databases:['school_data']},
    {...common,name:'auth',script:bundle.outputFiles[0].text,bindings,durableObjects:{AUTH_STATE:{className:'SessionRegistry',useSQLite:true}}}
  ]}));
  t.after(()=>mf.dispose());
  const auth=await mf.getWorker('auth'), main=await mf.getWorker('site');
  const login=async password=>(await auth.fetch('https://auth.test/api/login',{method:'POST',
    body:JSON.stringify({username:bindings.MAIN_USERNAME,password,appKey:bindings.APP_LOGIN_KEY})})).json();
  const student = await login(bindings.MAIN_PASSWORD), parent = await login(bindings.PARENTS_PASSWORD);
  const call = (path,session,method='GET',body)=>main.fetch('https://main.test/api/'+path,{method,headers:{
    authorization:'Bearer '+session.jwt,'content-type':'application/json'
  },body:JSON.stringify(body)});
  assert.equal((await call('settings/privacy',parent)).status,403);
  assert.equal((await call('files/grant',parent,'POST',{})).status,403);
  const granted = await call('files/grant',student,'POST',{});
  assert.equal(granted.status,200);
  const {grant} = (await granted.json()).resp;
  assert.ok(grant);
  const drive = path => main.fetch('https://main.test/api/'+path,{headers:{authorization:'LumarisFiles '+grant}});
  assert.equal((await drive('ed/grades')).status,403);
  assert.equal((await drive('files/read/test')).status,403);
  const file = await drive('files/content/dossier%2Ftest');
  assert.equal(file.status,200);
  assert.deepEqual([...new Uint8Array(await file.arrayBuffer())],[0,255,1]);
  assert.equal((await (await call('files/grant',student,'POST',{previous:grant})).json()).resp.grant,grant);
  const initial = await call('settings/privacy',student);
  assert.equal(initial.status,200,await initial.clone().text());
  assert.equal((await initial.json()).resp.homeworkAI,false);
  assert.equal((await (await call('settings/privacy',student,'PUT',{homeworkAI:true})).json()).resp.homeworkAI,true);
  assert.equal((await (await call('auth/logout',student,'POST')).json()).revoked,true);
  assert.equal((await call('settings/privacy',student)).status,401);
  assert.equal((await drive('files/content/test')).status,401);
  const remembered = await login(bindings.MAIN_PASSWORD);
  const authCall = async (path, body)=>(await call('auth/'+path,remembered,'POST',body)).json();
  const {sessionId} = await authCall('remember',remembered);
  assert.ok(sessionId);
  assert.equal((await authCall('session-resolve',{sessionId})).valid,true);
  assert.equal((await authCall('session-revoke',{sessionId})).revoked,true);
  assert.equal((await authCall('session-resolve',{sessionId})).reason,'session_expired');
  assert.equal((await call('settings/privacy',remembered)).status,401);
  const second = await login(bindings.MAIN_PASSWORD);
  assert.equal((await (await call('settings/privacy',second,'POST',{scope:'all_sessions'})).json()).resp.revoked,true);
  assert.equal((await call('settings/privacy',second)).status,401);
  assert.equal((await call('settings/privacy',parent)).status,401);
});

test('concurrent password checks share a fixed attempt budget across session resets', async t=>{
  const {post}=await setup(t);
  const check = password => post('password/verify',{password});
  const checks=await Promise.all(Array.from({length:12},()=>check('incorrect')));
  assert.equal(checks.filter(r=>r.status===403).length,10);
  assert.equal(checks.filter(r=>r.status===429).length,2);
  await post('session/reset',{});
  assert.equal((await check(bindings.MAIN_PASSWORD)).status,429);
  assert.equal((await post('password/verify',{password:bindings.MAIN_PASSWORD},
    {'X-Lumaris-Client-IP':'192.0.2.1'})).status,200);
});

test('native ED import, marks, timetable, homework, binary and multipart through the real service bindings',async t=>{
  const sources=['../main-client-worker/src/index.ts','../ed_client_worker/src/index.ts'];
  if (!sources.every(path=>existsSync(path))) return t.skip('requires sibling Workers');
  const [main,ed]=await Promise.all(sources.map(async file=>(await build({
    entryPoints:[file],platform:'node',external:['cloudflare:workers'],bundle:true,format:'esm',write:false
  })).outputFiles[0].text));
  const common={modules:true,compatibilityDate:'2026-07-19',compatibilityFlags:['nodejs_compat']};
  const notes={code:200,data:{notes:[{valeur:'7,5',noteSur:10,libelleMatiere:'Arts',codePeriode:'A001'}]}};
  const date=new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/Paris'}).format(new Date());
  const timetable={code:200,data:[{date,horaireDebut:'08:15',horaireFin:'09:15',libelle:'Arts'}]};
  const homeworks={code:200,data:{[date]:[{idDevoir:140991,matiere:'Arts',titre:'Dessin',fait:false}]}};
  const path='\\RNE\\W\\17\\Été #2.pdf';
  let upload, expired=false;
  const provider=async req=>{
    assert.equal(req.headers.get('x-token'),'sample-session');
    const url=new URL(req.url);
    if(expired) return Response.json({code:525});
    if(url.pathname.endsWith('/notes.awp')) return Response.json(notes);
    if(url.pathname.endsWith('/emploidutemps.awp')) return Response.json(timetable);
    if(url.pathname.endsWith('/cahierdetexte.awp')) return Response.json({code:200});
    if(url.pathname.endsWith('/cloud/W/17.awp')) return Response.json({code:200,data:[{type:'file',id:path,libelle:'Été #2.pdf'}]});
    if(url.pathname.endsWith('/telechargement.awp')) {
      assert.equal(new URLSearchParams(await req.text()).get('fichierId'),path);
      return new Response(new Uint8Array([37,80,68,70]),{headers:{'content-type':'application/pdf'}});
    }
    if(url.pathname.endsWith('/televersement.awp')){
      const form=await req.formData();
      upload=[url.searchParams.get('dest'),await form.get('file').text()];
      return Response.json({code:200,data:{}});
    }
    return Response.json({code:404});
  };
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {...common,name:'main',script:main,serviceBindings:{AUTH_CLIENT_WORKER:'auth',ED_CLIENT:'ed'},d1Databases:{school_data:'school'}},
    {...common,name:'auth',script:bundle.outputFiles[0].text,bindings,durableObjects:{AUTH_STATE:{className:'SessionRegistry',useSQLite:true}}},
    {...common,name:'ed',script:ed,serviceBindings:{EGRESS:provider},d1Databases:{SCHOOL_DATA:'school'}}
  ]}));
  t.after(()=>mf.dispose());
  const auth=await mf.getWorker('auth'), account=await mf.getWorker('main');
  const session=await (await auth.fetch('https://auth.test/api/login',{method:'POST',
    body:JSON.stringify({username:bindings.MAIN_USERNAME,password:bindings.MAIN_PASSWORD,appKey:bindings.APP_LOGIN_KEY})})).json();
  const api=async(path,body,grant)=>{
    const multipart=body instanceof FormData ? new Response(body) : null;
    return account.fetch('https://main.test/api/'+path,{
    method:body?'POST':'GET',headers:{authorization:grant?'LumarisFiles '+grant:'Bearer '+session.jwt,
      filter:'true','content-type':multipart?.headers.get('content-type') || 'application/json'},
      body:multipart?await multipart.arrayBuffer():JSON.stringify(body)
    });
  };
  const result=async(...args)=>{
    const response=await api(...args);
    assert.equal(response.status,200,args[0]);
    return (await response.json()).resp;
  };
  const imported=await result('ed/session/full',{token:'sample-session',eleveId:81,payloads:{grades:{notes},homeworks,timetable}});
  assert.equal(imported.data.averages.trimestre1.moyenne_generale,15);
  assert.equal(imported.sync.timetable.stored,true);
  assert.equal(imported.data.subjects.subjects[0].name,"Arts");
  assert.equal((await result('ed/grades')).trimestre1.Arts.length,1);
  assert.equal(Object.values((await result('ed/timetable')).semaineA).flat()[0].horaireDebut,'08:15');
  assert.equal((await result('ed/homeworks',{id:140991,done:true})).done,true);
  const {grant}=await result('files/grant',{});
  assert.equal((await result('ed/files/list/W:17',undefined,grant)).files[0].id,path);
  const download=await api('ed/files/download/'+encodeURIComponent(path),undefined,grant);
  assert.equal(download.status,200);
  assert.equal(await download.text(),'%PDF');
  const form=new FormData();
  form.set('parent','\\RNE\\E\\81\\Dossier');
  form.set('file',new Blob(['Été']),'test.txt');
  assert.equal((await result('ed/files/upload',form,grant)).ok,true);
  assert.deepEqual(upload,['\\RNE\\E\\81\\Dossier','Été']);
  assert.equal((await api('ed/files/delete',{},grant)).status,403);
  expired=true;
  assert.equal((await api('ed/files/list/E',undefined,grant)).status,409);
  assert.equal((await api('ed/files/download/'+encodeURIComponent(path),undefined,grant)).status,409);
  assert.equal((await result('ed/grades'))._mirror,true);
  assert.equal((await result('ed/timetable'))._mirror,true);
});
