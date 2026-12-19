const J=(o,s=200,h={})=>new Response(JSON.stringify(o),{status:s,headers:{"content-type":"application/json",...h}});
const enc=new TextEncoder(),hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function hash(p,salt){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},k,256))}
const tok=r=>((r.headers.get("cookie")||"").match(/ts=([a-f0-9]+)/)||[])[1];
const who=async(env,r)=>{const t=tok(r);return t?await env.DB.prepare("SELECT u.u,u.admin FROM sessions s JOIN users u ON u.u=s.u WHERE s.t=?1 AND s.exp>?2").bind(t,Date.now()).first():null};
async function login(env,u){const t=hex(crypto.getRandomValues(new Uint8Array(24)));await env.DB.prepare("INSERT INTO sessions VALUES(?1,?2,?3)").bind(t,u,Date.now()+30*864e5).run();return "ts="+t+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"}
const SYS="تو «دستیار هوشمند TURKSUB» هستی؛ یک دستیار همه‌کاره. به هر سؤال کاربر (عمومی، علمی، سرگرمی، سریال‌ها، برنامه‌نویسی، نوشتن، ترجمه و ...) با فارسی روان، دقیق و مفید پاسخ بده و در صورت نیاز مثال بزن. اطلاعات سایت: TURKSUB سایت فارسی تماشای آنلاین و دانلود سریال‌های ترکی است؛ هر قسمت دو نسخه دارد (زیرنویس فارسی چسبیده و زبان اصلی ترکی) و کاربر از صفحه‌ی قسمت پخش یا دانلود را انتخاب می‌کند؛ بخش «پشتیبانی» برای ثبت تیکت و گفت‌وگو با پشتیبان انسانی است. اگر مطمئن نیستی حدس نزن و صادقانه بگو؛ برای مشکلات فنی یا حساب کاربری که خودت نمی‌توانی حل کنی، کاربر را به ثبت تیکت راهنمایی کن.";
async function api(r,env,p){
 const m=r.method,me=await who(env,r);
 if(p=="series"&&m=="GET"){const {results}=await env.DB.prepare("SELECT data FROM series").all();return J(results.map(x=>JSON.parse(x.data)).sort((a,b)=>a.id-b.id))}
 if(p=="me")return J(me?{u:me.u,admin:!!me.admin}:{});
 if(p=="logout"&&m=="POST"){const t=tok(r);if(t)await env.DB.prepare("DELETE FROM sessions WHERE t=?1").bind(t).run();return J({ok:1},200,{"set-cookie":"ts=; Path=/; Max-Age=0"})}
 if(m=="POST"&&(p=="login"||p=="register")){
  const {u,p:pw}=await r.json().catch(()=>({}));
  if(typeof u!="string"||typeof pw!="string"||u.length<3||u.length>30||pw.length<6||!/^[A-Za-z0-9_]+$/.test(u))return J({error:"نام کاربری ۳ تا ۳۰ حرف انگلیسی/عدد و رمز حداقل ۶ کاراکتر باشد"},400);
  let row=await env.DB.prepare("SELECT * FROM users WHERE u=?1").bind(u).first();
  if(p=="register"){if(row)return J({error:"این نام کاربری وجود دارد"},409);
   const n=(await env.DB.prepare("SELECT COUNT(*) c FROM users").first()).c,salt=hex(crypto.getRandomValues(new Uint8Array(12)));
   await env.DB.prepare("INSERT INTO users VALUES(?1,?2,?3,?4)").bind(u,salt,await hash(pw,salt),n==0?1:0).run();row={u,admin:n==0?1:0}}
  else if(!row||row.hash!==await hash(pw,row.salt))return J({error:"نام کاربری یا رمز اشتباه است"},401);
  return J({u:row.u,admin:!!row.admin},200,{"set-cookie":await login(env,row.u)})}
 if(m=="POST"&&p=="support"){if(!me)return J({error:"login"},401);if(!env.AI)return J({fallback:1});
  const b=await r.json().catch(()=>({})),q=String(b.q||"").slice(0,500);if(!q)return J({fallback:1});
  const h=(Array.isArray(b.h)?b.h:[]).slice(-6).map(x=>({role:x.r=="a"?"assistant":"user",content:String(x.t||"").slice(0,500)}));
  try{const o=await env.AI.run(env.AI_MODEL||"@cf/meta/llama-3.1-8b-instruct",{messages:[{role:"system",content:SYS},...h,{role:"user",content:q}],max_tokens:500});return J({reply:o.response})}catch(e){return J({fallback:1})}}
 if(p=="tickets"||p.startsWith("tickets/")){
  if(!me)return J({error:"ابتدا وارد شوید"},401);
  const [,id,act]=p.split("/");
  if(!id){
   if(m=="GET"){const st=me.admin?env.DB.prepare("SELECT * FROM tickets ORDER BY (status='open') DESC, ts DESC LIMIT 200"):env.DB.prepare("SELECT * FROM tickets WHERE u=?1 ORDER BY ts DESC LIMIT 100").bind(me.u);const {results}=await st.all();return J(results)}
   if(m=="POST"){const b=await r.json().catch(()=>({})),sj=String(b.subject||"").trim().slice(0,80),bd=String(b.body||"").trim().slice(0,2000);
    if(sj.length<3||bd.length<5)return J({error:"موضوع و متن پیام را کامل بنویسید"},400);
    const c=(await env.DB.prepare("SELECT COUNT(*) c FROM tickets WHERE u=?1 AND status!='closed'").bind(me.u).first()).c;if(c>=5)return J({error:"حداکثر ۵ تیکت باز مجاز است"},429);
    const now=Date.now(),t=await env.DB.prepare("INSERT INTO tickets(u,subject,status,ts) VALUES(?1,?2,'open',?3)").bind(me.u,sj,now).run(),tid=t.meta.last_row_id;
    await env.DB.prepare("INSERT INTO tmsgs(tid,u,adm,body,ts) VALUES(?1,?2,0,?3,?4)").bind(tid,me.u,bd,now).run();return J({id:tid})}}
  const t=await env.DB.prepare("SELECT * FROM tickets WHERE id=?1").bind(id).first();if(!t||(t.u!=me.u&&!me.admin))return J({error:"تیکت پیدا نشد"},404);
  if(m=="GET"){const {results}=await env.DB.prepare("SELECT u,adm,body,ts FROM tmsgs WHERE tid=?1 ORDER BY id").bind(id).all();return J({t,msgs:results})}
  if(m=="POST"&&act=="close"){await env.DB.prepare("UPDATE tickets SET status='closed' WHERE id=?1").bind(id).run();return J({ok:1})}
  if(m=="POST"){if(t.status=="closed")return J({error:"این تیکت بسته شده است"},400);const b=await r.json().catch(()=>({})),bd=String(b.body||"").trim().slice(0,2000);if(!bd)return J({error:"متن پیام خالی است"},400);const now=Date.now();
   await env.DB.prepare("INSERT INTO tmsgs(tid,u,adm,body,ts) VALUES(?1,?2,?3,?4,?5)").bind(id,me.u,me.admin?1:0,bd,now).run();
   await env.DB.prepare("UPDATE tickets SET status=?1,ts=?2 WHERE id=?3").bind(me.admin?"answered":"open",now,id).run();return J({ok:1})}}
 if(p.startsWith("series/")){
  if(!me||!me.admin)return J({error:"forbidden"},403);const id=p.slice(7);
  if(m=="DELETE"){await env.DB.prepare("DELETE FROM series WHERE id=?1").bind(id).run();return J({ok:1})}
  if(m=="PUT"){const t=await r.text();if(t.length>1500000)return J({error:"too big"},413);let d;try{d=JSON.parse(t)}catch(e){return J({error:"bad json"},400)}
   if(String(d.id)!==id)return J({error:"id mismatch"},400);await env.DB.prepare("INSERT OR REPLACE INTO series VALUES(?1,?2)").bind(id,t).run();return J({ok:1})}}
 return J({error:"not found"},404)}

export default{async fetch(r,env){const u=new URL(r.url);if(u.pathname.startsWith("/api/"))return api(r,env,u.pathname.slice(5));return env.ASSETS.fetch(r)}}
