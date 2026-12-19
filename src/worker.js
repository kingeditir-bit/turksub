const J=(o,s=200,h={})=>new Response(JSON.stringify(o),{status:s,headers:{"content-type":"application/json",...h}});
const enc=new TextEncoder(),hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function hash(p,salt){const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},k,256))}
const tok=r=>((r.headers.get("cookie")||"").match(/ts=([a-f0-9]+)/)||[])[1];
const who=async(env,r)=>{const t=tok(r);return t?await env.DB.prepare("SELECT u.u,u.admin FROM sessions s JOIN users u ON u.u=s.u WHERE s.t=?1 AND s.exp>?2").bind(t,Date.now()).first():null};
async function login(env,u){const t=hex(crypto.getRandomValues(new Uint8Array(24)));await env.DB.prepare("INSERT INTO sessions VALUES(?1,?2,?3)").bind(t,u,Date.now()+30*864e5).run();return "ts="+t+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"}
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
  const b=await r.json().catch(()=>({})),q=String(b.q||"").slice(0,300);if(!q)return J({fallback:1});
  try{const o=await env.AI.run("@cf/meta/llama-3.1-8b-instruct",{messages:[{role:"system",content:"تو پشتیبان سایت TURKSUB هستی؛ سایتی فارسی برای تماشای آنلاین و دانلود سریال‌های ترکی که هر قسمت دو نسخه دارد: زیرنویس فارسی چسبیده و زبان اصلی ترکی. فقط فارسی، کوتاه (حداکثر سه جمله) و مودبانه پاسخ بده. فقط درباره‌ی استفاده از سایت و سریال‌ها جواب بده؛ اگر نمی‌دانی بگو با مدیر سایت تماس بگیرند."},{role:"user",content:q}],max_tokens:200});return J({reply:o.response})}catch(e){return J({fallback:1})}}
 if(p.startsWith("series/")){
  if(!me||!me.admin)return J({error:"forbidden"},403);const id=p.slice(7);
  if(m=="DELETE"){await env.DB.prepare("DELETE FROM series WHERE id=?1").bind(id).run();return J({ok:1})}
  if(m=="PUT"){const t=await r.text();if(t.length>1500000)return J({error:"too big"},413);let d;try{d=JSON.parse(t)}catch(e){return J({error:"bad json"},400)}
   if(String(d.id)!==id)return J({error:"id mismatch"},400);await env.DB.prepare("INSERT OR REPLACE INTO series VALUES(?1,?2)").bind(id,t).run();return J({ok:1})}}
 return J({error:"not found"},404)}

export default{async fetch(r,env){const u=new URL(r.url);if(u.pathname.startsWith("/api/"))return api(r,env,u.pathname.slice(5));return env.ASSETS.fetch(r)}}
