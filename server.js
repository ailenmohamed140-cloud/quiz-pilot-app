// Quiz pilot server: zero dependencies. Run: TEACHER_KEY=xxxx node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||8080, DB=process.env.DB_FILE||path.join(__dirname,'data.json');
const PUB=__dirname;
const STATIC=new Set(['index.html','teacher.html','sw.js','manifest.webmanifest','icon-180.png','icon-192.png','icon-512.png','avatar.webp']);
let content=null; // quiz content (questions + answers) is loaded from private Redis, never stored in the public repo
// Storage: Upstash Redis REST when UPSTASH_REDIS_REST_URL/TOKEN are set (survives Render free spin-down), else a local file.
const RU=process.env.UPSTASH_REDIS_REST_URL,RT=process.env.UPSTASH_REDIS_REST_TOKEN,PFX=process.env.QP_PREFIX||'quizpilot',KEY=PFX+':db',CKEY=PFX+':content';
let db={students:{}};
const previews={}; // teacher preview links: token -> {grade, exp} (in-memory, 12h)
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
// youtube id from the usual link shapes, or null when it is not a youtube link
function ytId(u){const s=String(u||'').trim();if(!s)return null;let m=s.match(/(?:youtube\.com|youtube-nocookie\.com)\/(?:watch\?(?:[^#]*&)?v=|shorts\/|embed\/|live\/|v\/)([A-Za-z0-9_-]{6,})/i)||s.match(/(?:^|[^A-Za-z0-9])(?:youtu\.be|youtube\.com)\/([A-Za-z0-9_-]{6,})/i);if(m)return m[1];if(/^[A-Za-z0-9_-]{11}$/.test(s))return s;return null;}
// content lives in Redis; a lesson link is a data edit, so this writes it back without a redeploy
async function saveContent(){if(!RU){fs.writeFileSync(path.join(__dirname,'content.json'),JSON.stringify(content,null,1));return;}for(let t=0;t<3;t++){try{await redis(['SET',CKEY,JSON.stringify(content)]);return;}catch(e){await new Promise(r=>setTimeout(r,400));}}throw new Error('content save');}
function gradeFor(s){const g=s&&s.grade?gradeById(s.grade):null;return g||content.grades[0];}
// Teacher preview: a short-lived token opens one grade as a student, no code and no device lock.
function previewAuth(b){const p=b&&previews[String(b.preview||'')];if(!p||p.exp<Date.now())return null;return gradeById(p.grade);}
function findQuiz(g,id){for(const u of g.units){const q=u.quizzes.find(x=>x.id===id);if(q)return q;}return null;}
function allQuizzes(g){const out=[];for(const u of g.units)for(const q of u.quizzes)out.push({id:q.id,title:q.title,total:q.questions.length,unit:u.title,video:q.video||''});return out;}
async function init(){
  if(RU){const v=await redis(['GET',KEY]);if(v)db=JSON.parse(v);const c=await redis(['GET',CKEY]);if(!c)throw new Error('no content in redis');content=normalize(JSON.parse(c));}
  else{if(fs.existsSync(DB))db=JSON.parse(fs.readFileSync(DB,'utf8'));content=normalize(JSON.parse(fs.readFileSync(path.join(__dirname,'content.json'),'utf8')));}
  if(!db.teacherKey)db.teacherKey=process.env.TEACHER_KEY||crypto.randomBytes(5).toString('hex');
  // an explicitly set TEACHER_KEY always wins, so it can be rotated from the host dashboard
  if(process.env.TEACHER_KEY)db.teacherKey=process.env.TEACHER_KEY;
  save();
}
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript','.webp':'image/webp','.json':'application/json','.png':'image/png','.webmanifest':'application/manifest+json','.css':'text/css'};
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
const isTeacher=(req,u)=>{const k=req.headers['x-teacher-key']||u.searchParams.get('key');return k&&k===db.teacherKey;};
async function handler(req,res){
  const u=new URL(req.url,'http://x');const p=u.pathname;
  try{
  if(p.startsWith('/api/')){
    if(p==='/api/login'&&req.method==='POST'){const b=await body(req);const pv=previewAuth(b);if(pv)return send(res,200,{name:'المستر',grade:pv.id,gradeName:pv.name,results:{},preview:true});const a=auth(b);if(a.err){return send(res,403,{error:a.err});}save();const g=gradeFor(a.s);return send(res,200,{name:a.s.name,grade:g.id,gradeName:g.name,results:a.s.results||{}});}
    if(p==='/api/content'&&req.method==='POST'){const b=await body(req);const pv=previewAuth(b);if(pv)return send(res,200,{name:pv.name,units:pv.units,preview:true});const a=auth(b);if(a.err)return send(res,403,{error:a.err});const g=gradeFor(a.s);return send(res,200,{name:g.name,units:g.units});}
    if(p==='/api/result'&&req.method==='POST'){const b=await body(req);const pv=previewAuth(b);
      if(pv){const qz0=findQuiz(pv,b.quiz);if(!qz0||!Array.isArray(b.answers))return send(res,400,{error:'bad'});let sc0=0;qz0.questions.forEach((q,i)=>{if(b.answers[i]===q.answer)sc0++;});return send(res,200,{score:sc0,total:qz0.questions.length,results:{},preview:true});}
      const a=auth(b);if(a.err)return send(res,403,{error:a.err});
      const qz=findQuiz(gradeFor(a.s),b.quiz);if(!qz||!Array.isArray(b.answers))return send(res,400,{error:'bad'});
      // score is computed on the server from the answers, not trusted from the client
      let score=0;qz.questions.forEach((q,i)=>{if(b.answers[i]===q.answer)score++;});
      a.s.results=a.s.results||{};const r=a.s.results[b.quiz]||{attempts:0,best:0};
      r.attempts++;r.last=score;r.best=Math.max(r.best,score);r.total=qz.questions.length;r.at=new Date().toISOString();a.s.results[b.quiz]=r;save();
      return send(res,200,{score,total:r.total,results:a.s.results});}
    // teacher
    if(p.startsWith('/api/teacher/')){
      if(!isTeacher(req,u))return send(res,401,{error:'key'});
      if(p==='/api/teacher/list')return send(res,200,{grades:content.grades.map(g=>({id:g.id,name:g.name,units:g.units.map(x=>({id:x.id,title:x.title,quizzes:x.quizzes.map(q=>({id:q.id,title:q.title,total:q.questions.length,video:q.video||''}))}))})),quizzes:content.grades.flatMap(allQuizzes),students:Object.entries(db.students).map(([code,s])=>({code,name:s.name,grade:gradeFor(s).id,bound:!!s.device,lastSeen:s.lastSeen||null,results:s.results||{}}))});
      if(p==='/api/teacher/link'&&req.method==='POST'){const b=await body(req);const g=gradeById(b.grade);if(!g)return send(res,400,{error:'grade'});const qz=findQuiz(g,b.quiz);if(!qz)return send(res,404,{error:'quiz'});const f=b.field==='review'?'review':'video';const raw=String(b.url||'').trim();if(!raw){delete qz[f];await saveContent();return send(res,200,{ok:true,quiz:qz.id,video:''});}const v=ytId(raw);if(!v)return send(res,400,{error:'url'});qz[f]='https://www.youtube.com/watch?v='+v;await saveContent();return send(res,200,{ok:true,quiz:qz.id,video:qz[f]});}
      if(p==='/api/teacher/add'&&req.method==='POST'){const b=await body(req);const n=String(b.name||'').trim().slice(0,60);if(!n)return send(res,400,{error:'name'});const g=b.grade&&gradeById(b.grade)?b.grade:content.grades[0].id;const c=newCode();db.students[c]={name:n,grade:g,created:new Date().toISOString(),results:{}};save();return send(res,200,{code:c,name:n,grade:g});}
      if(p==='/api/teacher/grade'&&req.method==='POST'){const b=await body(req);const s=db.students[norm(b.code)];if(!s)return send(res,404,{error:'none'});if(!gradeById(b.grade))return send(res,400,{error:'grade'});s.grade=b.grade;save();return send(res,200,{ok:true,grade:s.grade});}
      if(p==='/api/teacher/reset'&&req.method==='POST'){const b=await body(req);const s=db.students[norm(b.code)];if(!s)return send(res,404,{error:'none'});delete s.device;delete s.boundAt;save();return send(res,200,{ok:true});}
      if(p==='/api/teacher/preview'&&req.method==='POST'){const b=await body(req);const g=gradeById(b.grade);if(!g)return send(res,400,{error:'grade'});const t=crypto.randomBytes(12).toString('base64url');previews[t]={grade:g.id,exp:Date.now()+12*3600*1000};return send(res,200,{ok:true,url:'/?preview='+t});}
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
