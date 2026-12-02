// Quiz pilot server: zero dependencies. Run: TEACHER_KEY=xxxx node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||8080, DB=process.env.DB_FILE||path.join(__dirname,'data.json');
const PUB=__dirname;
const STATIC=new Set(['index.html','teacher.html','sw.js','manifest.webmanifest','icon-180.png','icon-192.png','icon-512.png']);
let content=null; // quiz content (questions + answers) is loaded from private Redis, never stored in the public repo
// Storage: Upstash Redis REST when UPSTASH_REDIS_REST_URL/TOKEN are set (survives Render free spin-down), else a local file.
const RU=process.env.UPSTASH_REDIS_REST_URL,RT=process.env.UPSTASH_REDIS_REST_TOKEN,PFX=process.env.QP_PREFIX||'quizpilot',KEY=PFX+':db',CKEY=PFX+':content';
let db={students:{}};
async function redis(cmd){const r=await fetch(RU,{method:'POST',headers:{Authorization:'Bearer '+RT,'Content-Type':'application/json'},body:JSON.stringify(cmd)});if(!r.ok)throw new Error('redis '+r.status);return (await r.json()).result;}
let saving=false,dirty=false;
function save(){
  if(!RU){fs.writeFileSync(DB,JSON.stringify(db,null,1));return;}
  dirty=true;if(saving)return;saving=true;
  (async()=>{while(dirty){dirty=false;for(let t=0;t<3;t++){try{await redis(['SET',KEY,JSON.stringify(db)]);break;}catch(e){console.error('save fail',e.message);await new Promise(r=>setTimeout(r,500));}}}saving=false;})();
}
// Content shape: {grades:[{id,name,units:[{id,title,quizzes:[{id,title,questions:[...]}]}]}]}
// An older single-unit file {unit,quizzes} is accepted and wrapped as one grade.
function normalize(c){
  if(c&&Array.isArray(c.grades)&&c.grades.length)return c;
  return {grades:[{id:'p3',name:'الصف الثالث الإعدادي',units:[{id:'u1',title:(c&&c.unit)||'',quizzes:(c&&c.quizzes)||[]}]}]};
}
function gradeById(id){return content.grades.find(g=>g.id===id)||null;}
function gradeFor(s){const g=s&&s.grade?gradeById(s.grade):null;return g||content.grades[0];}
function findQuiz(g,id){for(const u of g.units){const q=u.quizzes.find(x=>x.id===id);if(q)return q;}return null;}
function allQuizzes(g){const out=[];for(const u of g.units)for(const q of u.quizzes)out.push({id:q.id,title:q.title,total:q.questions.length,unit:u.title});return out;}
async function init(){
  if(RU){const v=await redis(['GET',KEY]);if(v)db=JSON.parse(v);const c=await redis(['GET',CKEY]);if(!c)throw new Error('no content in redis');content=normalize(JSON.parse(c));}
  else{if(fs.existsSync(DB))db=JSON.parse(fs.readFileSync(DB,'utf8'));content=normalize(JSON.parse(fs.readFileSync(path.join(__dirname,'content.json'),'utf8')));}
  if(!db.teacherKey)db.teacherKey=process.env.TEACHER_KEY||crypto.randomBytes(5).toString('hex');
  // an explicitly set TEACHER_KEY always wins, so it can be rotated from the host dashboard
  if(process.env.TEACHER_KEY)db.teacherKey=process.env.TEACHER_KEY;
  if(!Array.isArray(db.teacherPasskeys))db.teacherPasskeys=[];
  if(!db.teacherSessions||typeof db.teacherSessions!=='object')db.teacherSessions={};
  save();
}
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript','.json':'application/json','.png':'image/png','.webmanifest':'application/manifest+json','.css':'text/css'};
const send=(res,code,obj)=>{res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj));};
const body=req=>new Promise(r=>{let b='';req.on('data',c=>{b+=c;if(b.length>1e5)req.destroy();});req.on('end',()=>{try{r(JSON.parse(b||'{}'))}catch{r({})}});});
const norm=c=>String(c||'').replace(/[^0-9A-Za-z]/g,'').toUpperCase();
function newCode(){const A='ABCDEFGHJKMNPQRSTUVWXYZ23456789';for(;;){let c='';for(let i=0;i<6;i++)c+=A[crypto.randomInt(A.length)];if(!db.students[c])return c;}}
// Student auth: code must exist and device must match the first device it was used on.
function auth(b){
  const c=norm(b.code),s=db.students[c],dev=String(b.device||'');
  if(!s)return {err:'bad_code'};
  if(!dev||dev.length<8)return {err:'bad_device'};
  if(!s.device){s.device=dev;s.boundAt=new Date().toISOString();}
  else if(s.device!==dev)return {err:'other_device'};
  s.lastSeen=new Date().toISOString();
  return {c,s};
}
// ---- teacher auth: the teacher key, or a short-lived passkey session token ----
function newSession(){const t=crypto.randomBytes(24).toString('base64url');db.teacherSessions[t]=new Date(Date.now()+30*864e5).toISOString();save();return t;}
function validSession(t){const exp=db.teacherSessions&&db.teacherSessions[t];if(!exp)return false;if(new Date(exp).getTime()<Date.now()){delete db.teacherSessions[t];save();return false;}return true;}
const isTeacher=(req,u)=>{const k=req.headers['x-teacher-key']||u.searchParams.get('key');return !!(k&&(k===db.teacherKey||validSession(k)));};
// ---- WebAuthn (passkey) login for the teacher panel, minimal zero-dependency implementation ----
const RP_ID=process.env.QP_RP_ID||'quiz-pilot-app.onrender.com';
const ORIGINS=(process.env.QP_ORIGINS||('https://'+RP_ID)).split(',');
const b64u=b=>Buffer.from(b).toString('base64url');
const unb64u=s=>Buffer.from(String(s),'base64url');
const rpHash=()=>crypto.createHash('sha256').update(RP_ID).digest();
function cborDecode(buf,off){
  off=off||0;const ib=buf.readUInt8(off++),mt=ib>>5,ai=ib&31;
  const readLen=a=>{if(a<24)return a;if(a===24)return buf.readUInt8(off++);if(a===25){const v=buf.readUInt16BE(off);off+=2;return v;}if(a===26){const v=buf.readUInt32BE(off);off+=4;return v;}if(a===27){const v=Number(buf.readBigUInt64BE(off));off+=8;return v;}throw new Error('cbor-len');};
  if(mt===0)return [readLen(ai),off];
  if(mt===1)return [-1-readLen(ai),off];
  if(mt===2){const l=readLen(ai);return [buf.slice(off,off+l),off+l];}
  if(mt===3){const l=readLen(ai);return [buf.slice(off,off+l).toString('utf8'),off+l];}
  if(mt===4){const l=readLen(ai),arr=[];for(let i=0;i<l;i++){const r=cborDecode(buf,off);arr.push(r[0]);off=r[1];}return [arr,off];}
  if(mt===5){const l=readLen(ai),m={};for(let i=0;i<l;i++){const kr=cborDecode(buf,off);off=kr[1];const vr=cborDecode(buf,off);off=vr[1];m[kr[0]]=vr[0];}return [m,off];}
  if(mt===7){if(ai===20)return [false,off];if(ai===21)return [true,off];if(ai===22)return [null,off];throw new Error('cbor-simple');}
  throw new Error('cbor-mt'+mt);
}
function coseToJwk(cose){
  if(cose[1]===2)return {kty:'EC',crv:'P-256',x:b64u(cose[-2]),y:b64u(cose[-3])};      // EC2, ES256
  if(cose[1]===3)return {kty:'RSA',n:b64u(cose[-1]),e:b64u(cose[-2])};               // RSA, RS256
  throw new Error('cose-kty');
}
function parseAuthData(ad){
  const rph=ad.slice(0,32),flags=ad[32],counter=ad.readUInt32BE(33);
  let pos=37,credId=null,cose=null;
  if(flags&0x40){pos+=16;const cl=ad.readUInt16BE(pos);pos+=2;credId=ad.slice(pos,pos+cl);pos+=cl;const r=cborDecode(ad,pos);cose=r[0];}
  return {rph,flags,counter,credId,cose};
}
const challenges=new Map();
function newChallenge(kind){const c=crypto.randomBytes(32).toString('base64url');challenges.set(c,{kind,ts:Date.now()});return c;}
function takeChallenge(c,kind){const v=challenges.get(c);challenges.delete(c);return !!(v&&v.kind===kind&&Date.now()-v.ts<5*60e3);}
setInterval(()=>{const n=Date.now();for(const[k,v]of challenges)if(n-v.ts>6*60e3)challenges.delete(k);},60000).unref();
function checkClientData(cdB64,expectType){
  let cd;try{cd=JSON.parse(unb64u(cdB64).toString('utf8'));}catch{throw new Error('clientdata');}
  if(cd.type!==expectType)throw new Error('type');
  if(!ORIGINS.includes(cd.origin))throw new Error('origin');
  if(!cd.challenge||!takeChallenge(cd.challenge,expectType==='webauthn.create'?'reg':'login'))throw new Error('challenge');
}
function pkOpts(c){return {challenge:c,rp:{name:'إشرحلي رياضة',id:RP_ID},timeout:60000,userVerification:'required'};}
async function handler(req,res){
  const u=new URL(req.url,'http://x');const p=u.pathname;
  try{
  if(p.startsWith('/api/')){
    if(p==='/api/login'&&req.method==='POST'){const a=auth(await body(req));if(a.err){return send(res,403,{error:a.err});}save();const g=gradeFor(a.s);return send(res,200,{name:a.s.name,grade:g.id,gradeName:g.name,results:a.s.results||{}});}
    if(p==='/api/content'&&req.method==='POST'){const a=auth(await body(req));if(a.err)return send(res,403,{error:a.err});const g=gradeFor(a.s);return send(res,200,{name:g.name,units:g.units});}
    if(p==='/api/result'&&req.method==='POST'){const b=await body(req);const a=auth(b);if(a.err)return send(res,403,{error:a.err});
      const qz=findQuiz(gradeFor(a.s),b.quiz);if(!qz||!Array.isArray(b.answers))return send(res,400,{error:'bad'});
      // score is computed on the server from the answers, not trusted from the client
      let score=0;qz.questions.forEach((q,i)=>{if(b.answers[i]===q.answer)score++;});
      a.s.results=a.s.results||{};const r=a.s.results[b.quiz]||{attempts:0,best:0};
      r.attempts++;r.last=score;r.best=Math.max(r.best,score);r.total=qz.questions.length;r.at=new Date().toISOString();a.s.results[b.quiz]=r;save();
      return send(res,200,{score,total:r.total,results:a.s.results});}
    // teacher
    if(p.startsWith('/api/teacher/')){
      // passkey login endpoints are public (they ARE the login)
      if(p==='/api/teacher/passkey/login-options'&&req.method==='POST'){
        if(!db.teacherPasskeys.length)return send(res,404,{error:'no_passkeys'});
        const o=pkOpts(newChallenge('login'));
        o.allowCredentials=db.teacherPasskeys.map(k=>({type:'public-key',id:k.id,transports:['internal']}));
        return send(res,200,o);
      }
      if(p==='/api/teacher/passkey/login-verify'&&req.method==='POST'){
        try{
          const b=await body(req);
          const cred=db.teacherPasskeys.find(k=>k.id===b.id);if(!cred)return send(res,403,{error:'unknown_credential'});
          checkClientData(b.response.clientDataJSON,'webauthn.get');
          const adBytes=unb64u(b.response.authenticatorData),ad=parseAuthData(adBytes);
          if(!ad.rph.equals(rpHash()))throw new Error('rp');
          if(!(ad.flags&0x01))throw new Error('up');
          if(!(ad.flags&0x04))throw new Error('uv');
          if(ad.counter||cred.counter){if(ad.counter<=(cred.counter||0))throw new Error('counter');cred.counter=ad.counter;}
          const signed=Buffer.concat([adBytes,crypto.createHash('sha256').update(unb64u(b.response.clientDataJSON)).digest()]);
          const ok=crypto.verify('sha256',signed,{key:crypto.createPublicKey({key:cred.jwk,format:'jwk'}),dsaEncoding:'ieee-p1363'},unb64u(b.response.signature));
          if(!ok)return send(res,403,{error:'signature'});
          cred.lastUsed=new Date().toISOString();save();
          return send(res,200,{ok:true,token:newSession()});
        }catch(e){return send(res,400,{error:'webauthn:'+e.message});}
      }
      if(!isTeacher(req,u))return send(res,401,{error:'key'});
      if(p==='/api/teacher/passkey/register-options'&&req.method==='POST'){
        const o=pkOpts(newChallenge('reg'));
        o.user={id:b64u('teacher'),name:'teacher',displayName:'م/ محمد رضا'};
        o.pubKeyCredParams=[{type:'public-key',alg:-7},{type:'public-key',alg:-257}];
        o.authenticatorSelection={authenticatorAttachment:'platform',residentKey:'preferred',userVerification:'required'};
        o.attestation='none';
        o.excludeCredentials=db.teacherPasskeys.map(k=>({type:'public-key',id:k.id,transports:['internal']}));
        return send(res,200,o);
      }
      if(p==='/api/teacher/passkey/register-verify'&&req.method==='POST'){
        try{
          const b=await body(req);
          checkClientData(b.response.clientDataJSON,'webauthn.create');
          const [att]=cborDecode(unb64u(b.response.attestationObject));
          if(!att||!att.authData)throw new Error('attestation');
          const ad=parseAuthData(att.authData);
          if(!ad.rph.equals(rpHash()))throw new Error('rp');
          if(!(ad.flags&0x01))throw new Error('up');
          if(!(ad.flags&0x04))throw new Error('uv');
          if(!ad.credId||!ad.cose)throw new Error('nocred');
          const id=b64u(ad.credId);
          db.teacherPasskeys=db.teacherPasskeys.filter(k=>k.id!==id);
          db.teacherPasskeys.push({id,jwk:coseToJwk(ad.cose),counter:ad.counter,name:String(b.name||'').slice(0,60)||'جهاز',created:new Date().toISOString()});
          save();
          return send(res,200,{ok:true,id});
        }catch(e){return send(res,400,{error:'webauthn:'+e.message});}
      }
      if(p==='/api/teacher/passkey/list')return send(res,200,{passkeys:db.teacherPasskeys.map(k=>({id:k.id,name:k.name,created:k.created,lastUsed:k.lastUsed||null}))});
      if(p==='/api/teacher/passkey/remove'&&req.method==='POST'){const b=await body(req);db.teacherPasskeys=db.teacherPasskeys.filter(k=>k.id!==b.id);save();return send(res,200,{ok:true});}
      if(p==='/api/teacher/logout'&&req.method==='POST'){const k=req.headers['x-teacher-key'];if(k&&db.teacherSessions[k]){delete db.teacherSessions[k];save();}return send(res,200,{ok:true});}
      if(p==='/api/teacher/list')return send(res,200,{grades:content.grades.map(g=>({id:g.id,name:g.name,units:g.units.map(x=>({id:x.id,title:x.title,quizzes:x.quizzes.map(q=>({id:q.id,title:q.title,total:q.questions.length}))}))})),quizzes:content.grades.flatMap(allQuizzes),students:Object.entries(db.students).map(([code,s])=>({code,name:s.name,grade:gradeFor(s).id,bound:!!s.device,lastSeen:s.lastSeen||null,results:s.results||{}}))});
      if(p==='/api/teacher/add'&&req.method==='POST'){const b=await body(req);const n=String(b.name||'').trim().slice(0,60);if(!n)return send(res,400,{error:'name'});const g=b.grade&&gradeById(b.grade)?b.grade:content.grades[0].id;const c=newCode();db.students[c]={name:n,grade:g,created:new Date().toISOString(),results:{}};save();return send(res,200,{code:c,name:n,grade:g});}
      if(p==='/api/teacher/grade'&&req.method==='POST'){const b=await body(req);const s=db.students[norm(b.code)];if(!s)return send(res,404,{error:'none'});if(!gradeById(b.grade))return send(res,400,{error:'grade'});s.grade=b.grade;save();return send(res,200,{ok:true,grade:s.grade});}
      if(p==='/api/teacher/reset'&&req.method==='POST'){const b=await body(req);const s=db.students[norm(b.code)];if(!s)return send(res,404,{error:'none'});delete s.device;delete s.boundAt;save();return send(res,200,{ok:true});}
      if(p==='/api/teacher/delete'&&req.method==='POST'){const b=await body(req);delete db.students[norm(b.code)];save();return send(res,200,{ok:true});}
    }
    return send(res,404,{error:'nf'});
  }
  let f=p==='/'?'/index.html':p;f=path.normalize(f).replace(/^(\.\.[\/\\])+/,'');
  const fp=path.join(PUB,f);if(!STATIC.has(path.basename(fp))||path.dirname(fp)!==PUB||!fs.existsSync(fp)||fs.statSync(fp).isDirectory()){res.writeHead(404);return res.end('not found');}
  res.writeHead(200,{'Content-Type':mime[path.extname(fp)]||'application/octet-stream','Cache-Control':'no-cache'});fs.createReadStream(fp).pipe(res);
  }catch(e){send(res,500,{error:'server'});}
}
// pick up newly published content without a redeploy (students and results stay as they are)
if(RU)setInterval(async()=>{try{const c=await redis(['GET',CKEY]);if(c){const n=normalize(JSON.parse(c));if(JSON.stringify(n)!==JSON.stringify(content))content=n;}}catch(e){console.error('reload fail',e.message);}},120000);
init().then(()=>http.createServer(handler).listen(PORT,()=>console.log('up',PORT,RU?'(redis)':'(file)')));
