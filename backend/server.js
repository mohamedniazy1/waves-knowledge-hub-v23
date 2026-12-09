const crypto=require('crypto'),express=require('express'),fs=require('fs'),path=require('path');
const {Pool}=require('pg');require('dotenv').config({path:path.join(__dirname,'.env')});
const app=express(),port=process.env.PORT||3000,pool=new Pool({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:10000,idleTimeoutMillis:30000,max:10});
const secure=process.env.COOKIE_SECURE==='true'||process.env.NODE_ENV==='production';
const modules=['articles','b2bCases','disputes','refunds','partners','yachts','tasks','notifications','auditLogs'];
const permissions={admin:['state:read','state:write','admin:access'],editor:['state:read','state:write'],viewer:['state:read']};
const loginAttempts=new Map(),LOGIN_WINDOW_MS=15*60*1000,MAX_LOGIN_ATTEMPTS=5;
app.set('trust proxy',1);
app.disable('x-powered-by');
app.use((req,res,next)=>{
 const headers={
  'Cache-Control':'no-store',
  'X-Content-Type-Options':'nosniff',
  'X-Frame-Options':'DENY',
  'Referrer-Policy':'no-referrer',
  'Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cross-Origin-Opener-Policy':'same-origin',
  'Cross-Origin-Resource-Policy':'same-origin',
  'X-Permitted-Cross-Domain-Policies':'none',
  'Content-Security-Policy':"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'"+(secure?'; upgrade-insecure-requests':'')
 };
 if(secure)headers['Strict-Transport-Security']='max-age=15552000; includeSubDomains';
 res.set(headers);next()
});
app.use(express.json({limit:'10mb'}));
const token=()=>crypto.randomBytes(32).toString('base64url'),digest=x=>crypto.createHash('sha256').update(x).digest('hex'),email=x=>String(x||'').trim().toLowerCase(),valid=x=>typeof x==='string'&&x.length>=12&&x.length<=1024;
function hash(password){const salt=crypto.randomBytes(16).toString('hex');return salt+':'+crypto.scryptSync(password,salt,64).toString('hex')}
function verify(password,stored){if(typeof password!=='string'||password.length>1024)return false;const [salt,want]=String(stored||'').split(':');if(!/^[a-f0-9]{32}$/i.test(salt||'')||!/^[a-f0-9]{128}$/i.test(want||''))return false;const got=crypto.scryptSync(password,salt,64);return crypto.timingSafeEqual(got,Buffer.from(want,'hex'))}
const user=u=>({id:u.id,email:u.email,name:u.name,role:u.role,permissions:permissions[u.role]||[]});
function cookies(req){const out={};for(const part of String(req.headers.cookie||'').split(';')){const i=part.indexOf('=');if(i<1)continue;const key=part.slice(0,i).trim(),raw=part.slice(i+1);try{out[key]=decodeURIComponent(raw)}catch(_){out[key]=''}}return out}
function cookie(res,name,value,httpOnly=false,maxAge=0){const a=[`${name}=${encodeURIComponent(value)}`,'Path=/','SameSite=Lax'];if(httpOnly)a.push('HttpOnly');if(secure)a.push('Secure');if(maxAge)a.push(`Max-Age=${maxAge}`);res.append('Set-Cookie',a.join('; '))}
async function audit(action,actor,target,detail,req){await pool.query('INSERT INTO security_audit(action,actor_user_id,target_email,detail,ip_address) VALUES($1,$2,$3,$4,$5)',[action,actor||null,target||null,detail||null,req?.ip||null])}
async function session(res,u,req){
 const previous=cookies(req).waves_session;
 if(previous)await pool.query('DELETE FROM user_sessions WHERE token_hash=$1',[digest(previous)]);
 const t=token(),csrf=token();
 await pool.query("INSERT INTO user_sessions(token_hash,csrf_token,user_id,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '7 days')",[digest(t),csrf,u.id]);
 cookie(res,'waves_session',t,true,604800);cookie(res,'waves_csrf',csrf,false,604800);
 await audit('LOGIN',u.id,u.email,'Session created; prior browser session rotated',req)
}
async function load(req,res,next){try{const t=cookies(req).waves_session;if(!t)return next();const q=await pool.query("SELECT u.*,s.csrf_token FROM user_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()",[digest(t)]);if(q.rows[0]?.is_active)req.auth={user:q.rows[0],csrf:q.rows[0].csrf_token,hash:digest(t)};next()}catch(e){next(e)}}
const auth=(req,res,next)=>req.auth?next():res.status(401).json({error:'يجب تسجيل الدخول أولاً'});
const allowed=p=>(req,res,next)=>permissions[req.auth.user.role]?.includes(p)?next():res.status(403).json({error:'لا تملك الصلاحية المطلوبة'});
function safeEqual(a,b){
 if(typeof a!=='string'||typeof b!=='string')return false;
 const left=Buffer.from(a),right=Buffer.from(b);
 return left.length===right.length&&crypto.timingSafeEqual(left,right)
}
const csrf=(req,res,next)=>safeEqual(req.get('X-CSRF-Token'),req.auth.csrf)?next():res.status(403).json({error:'طلب الحماية غير صالح؛ أعد تسجيل الدخول'});
function loginKey(req,e){return `${req.ip}:${e}`}
function blocked(req,e){const k=loginKey(req,e),x=loginAttempts.get(k);if(!x)return false;if(Date.now()-x.first>LOGIN_WINDOW_MS){loginAttempts.delete(k);return false}return x.count>=MAX_LOGIN_ATTEMPTS}
function failedLogin(req,e){const now=Date.now(),k=loginKey(req,e),x=loginAttempts.get(k);if(!x||now-x.first>LOGIN_WINDOW_MS)loginAttempts.set(k,{first:now,count:1});else x.count++;if(loginAttempts.size>10000){for(const [key,value] of loginAttempts)if(now-value.first>LOGIN_WINDOW_MS)loginAttempts.delete(key);while(loginAttempts.size>10000)loginAttempts.delete(loginAttempts.keys().next().value)}}
function rateLimit({windowMs,max,message}){
 const buckets=new Map();
 return (req,res,next)=>{
  const now=Date.now(),key=req.ip||'unknown';
  let bucket=buckets.get(key);
  if(!bucket||now-bucket.startedAt>=windowMs){bucket={startedAt:now,count:0};buckets.set(key,bucket)}
  bucket.count++;
  if(bucket.count>max){
   const retry=Math.max(1,Math.ceil((windowMs-(now-bucket.startedAt))/1000));
   res.set('Retry-After',String(retry));
   return res.status(429).json({error:message||'طلبات كثيرة. حاول مرة أخرى بعد قليل'});
  }
  if(buckets.size>20000){
   for(const [k,v] of buckets)if(now-v.startedAt>=windowMs)buckets.delete(k);
   while(buckets.size>20000)buckets.delete(buckets.keys().next().value);
  }
  next()
 }
}
function sameOrigin(req,res,next){
 const method=req.method.toUpperCase();
 if(!['POST','PUT','PATCH','DELETE'].includes(method))return next();
 if(req.get('Sec-Fetch-Site')==='cross-site')return res.status(403).json({error:'تم رفض طلب من مصدر خارجي'});
 const origin=req.get('Origin');
 if(origin){
  try{if(new URL(origin).host!==req.get('host'))return res.status(403).json({error:'مصدر الطلب غير موثوق'})}
  catch(_){return res.status(403).json({error:'مصدر الطلب غير صالح'})}
 }
 next()
}
app.use('/api',rateLimit({windowMs:15*60*1000,max:300,message:'تم تجاوز الحد المسموح لطلبات الخدمة. حاول بعد 15 دقيقة'}));
app.use('/api/auth/login',rateLimit({windowMs:15*60*1000,max:10,message:'محاولات تسجيل الدخول كثيرة من هذا الاتصال. حاول بعد 15 دقيقة'}));
app.use('/api',sameOrigin);
app.use(load);
async function sendLoginOtp(to,code){
 if(process.env.NODE_ENV==='test'&&process.env.OTP_TEST_MODE==='true')return;
 const apiKey=process.env.BREVO_API_KEY,sender=process.env.BREVO_SENDER_EMAIL;
 if(!apiKey||!sender)throw new Error('Email OTP is not configured');
 const response=await fetch('https://api.brevo.com/v3/smtp/email',{method:'POST',headers:{'accept':'application/json','api-key':apiKey,'content-type':'application/json'},body:JSON.stringify({sender:{name:process.env.BREVO_SENDER_NAME||'Kernivo Security',email:sender},to:[{email:to}],subject:'Your Kernivo sign-in code',textContent:`Your Kernivo verification code is ${code}. It expires in 5 minutes. If you did not request this code, you can ignore this email.`,htmlContent:`<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:24px;color:#172033"><h2>Kernivo sign-in verification</h2><p>Use this one-time code to finish signing in:</p><div style="font-size:32px;font-weight:700;letter-spacing:8px;padding:18px;background:#f2f5f9;border-radius:10px;text-align:center">${code}</div><p>This code expires in 5 minutes and can only be used once.</p><p>If you did not request this code, ignore this message.</p></div>`})});
 if(!response.ok){const detail=await response.text().catch(()=> '');console.error('OTP email provider rejected request:',response.status,detail.slice(0,300));throw new Error('Could not send verification email')}
}
function otpDigest(challenge,code,salt){return digest(`${challenge}:${code}:${salt}`)}
async function issueOtp(u,req){
 await pool.query('DELETE FROM auth_login_challenges WHERE expires_at<=NOW()');
 const challenge=token(),code=process.env.NODE_ENV==='test'&&process.env.OTP_TEST_MODE==='true'?'123456':String(crypto.randomInt(0,1000000)).padStart(6,'0'),salt=crypto.randomBytes(16).toString('hex');
 await pool.query('DELETE FROM auth_login_challenges WHERE user_id=$1',[u.id]);
 await pool.query("INSERT INTO auth_login_challenges(challenge_hash,user_id,code_hash,code_salt,expires_at,resend_after,ip_address) VALUES($1,$2,$3,$4,NOW()+INTERVAL '5 minutes',NOW()+INTERVAL '30 seconds',$5)",[digest(challenge),u.id,otpDigest(challenge,code,salt),salt,req.ip||null]);
 try{await sendLoginOtp(u.email,code)}catch(error){await pool.query('DELETE FROM auth_login_challenges WHERE challenge_hash=$1',[digest(challenge)]);throw error}
 await audit('LOGIN_OTP_SENT',null,u.email,'Email verification code issued',req);
 return challenge
}
app.post('/api/auth/login',async(req,res,next)=>{try{const body=req.body||{},e=email(body.email),password=body.password;if(!e||e.length>254||typeof password!=='string'||password.length>1024){return res.status(400).json({error:'تحقق من البريد وكلمة المرور'})}if(blocked(req,e))return res.status(429).json({error:'تم إيقاف المحاولات مؤقتًا. أعد المحاولة بعد 15 دقيقة'});const q=await pool.query('SELECT * FROM app_users WHERE email=$1',[e]),u=q.rows[0];if(!u||!u.is_active||!verify(password,u.password_hash)){failedLogin(req,e);await audit('LOGIN_FAILED',null,e,'Invalid credentials',req);return res.status(401).json({error:'البريد أو كلمة المرور غير صحيحين'})}loginAttempts.delete(loginKey(req,e));const challengeId=await issueOtp(u,req);res.json({otpRequired:true,challengeId,maskedEmail:e.replace(/^(.).+(@.*)$/,'$1***$2')})}catch(e){if(e.message==='Email OTP is not configured'||e.message==='Could not send verification email')return res.status(503).json({error:'تعذر إرسال رمز التحقق. حاول لاحقًا أو تواصل مع مسؤول النظام'});next(e)}});
app.post('/api/auth/verify-otp',async(req,res,next)=>{try{const challenge=String(req.body?.challengeId||''),code=String(req.body?.code||'');if(!/^[A-Za-z0-9_-]{40,60}$/.test(challenge)||!/^\d{6}$/.test(code))return res.status(400).json({error:'رمز التحقق غير صالح'});const q=await pool.query("SELECT c.*,u.* FROM auth_login_challenges c JOIN app_users u ON u.id=c.user_id WHERE c.challenge_hash=$1 AND c.expires_at>NOW() AND u.is_active=TRUE",[digest(challenge)]),row=q.rows[0];if(!row)return res.status(401).json({error:'انتهت صلاحية رمز التحقق أو لم يعد صالحًا'});if(row.attempts>=5){await pool.query('DELETE FROM auth_login_challenges WHERE challenge_hash=$1',[digest(challenge)]);return res.status(429).json({error:'تم تجاوز عدد المحاولات. ابدأ تسجيل الدخول من جديد'})}const expected=otpDigest(challenge,code,row.code_salt);if(!safeEqual(expected,row.code_hash)){await pool.query('UPDATE auth_login_challenges SET attempts=attempts+1 WHERE challenge_hash=$1',[digest(challenge)]);await audit('LOGIN_OTP_FAILED',null,row.email,'Invalid email verification code',req);return res.status(401).json({error:'رمز التحقق غير صحيح'})}const consumed=await pool.query('DELETE FROM auth_login_challenges WHERE challenge_hash=$1 AND code_hash=$2 AND expires_at>NOW() RETURNING user_id',[digest(challenge),expected]);if(!consumed.rowCount)return res.status(401).json({error:'رمز التحقق انتهى أو تم استخدامه بالفعل'});await pool.query('UPDATE app_users SET last_login_at=NOW() WHERE id=$1',[row.user_id]);await session(res,row,req);await audit('LOGIN_OTP_VERIFIED',row.user_id,row.email,'Email verification completed',req);res.json({user:user(row)})}catch(e){next(e)}});
app.post('/api/auth/resend-otp',async(req,res,next)=>{try{const challenge=String(req.body?.challengeId||'');if(!/^[A-Za-z0-9_-]{40,60}$/.test(challenge))return res.status(400).json({error:'طلب إعادة الإرسال غير صالح'});const q=await pool.query("SELECT c.*,u.email FROM auth_login_challenges c JOIN app_users u ON u.id=c.user_id WHERE c.challenge_hash=$1 AND c.expires_at>NOW() AND u.is_active=TRUE",[digest(challenge)]),row=q.rows[0];if(!row)return res.status(401).json({error:'انتهت صلاحية طلب التحقق. ابدأ تسجيل الدخول من جديد'});if(Date.now()<new Date(row.resend_after).getTime())return res.status(429).json({error:'انتظر قليلًا قبل طلب رمز جديد'});if(row.resend_count>=3)return res.status(429).json({error:'وصلت للحد الأقصى لإعادة الإرسال. ابدأ تسجيل الدخول من جديد'});const code=String(crypto.randomInt(0,1000000)).padStart(6,'0'),salt=crypto.randomBytes(16).toString('hex');await pool.query("UPDATE auth_login_challenges SET code_hash=$1,code_salt=$2,attempts=0,resend_count=resend_count+1,expires_at=NOW()+INTERVAL '5 minutes',resend_after=NOW()+INTERVAL '30 seconds' WHERE challenge_hash=$3",[otpDigest(challenge,code,salt),salt,digest(challenge)]);await sendLoginOtp(row.email,code);await audit('LOGIN_OTP_RESENT',null,row.email,'Email verification code resent',req);res.json({ok:true})}catch(e){if(e.message==='Email OTP is not configured'||e.message==='Could not send verification email')return res.status(503).json({error:'تعذر إرسال رمز التحقق. حاول لاحقًا'});next(e)}});

app.get('/api/auth/me',auth,(req,res)=>res.json({user:user(req.auth.user)}));
app.post('/api/auth/logout',auth,csrf,async(req,res,next)=>{try{await pool.query('DELETE FROM user_sessions WHERE token_hash=$1',[req.auth.hash]);cookie(res,'waves_session','',true,-1);cookie(res,'waves_csrf','',false,-1);await audit('LOGOUT',req.auth.user.id,req.auth.user.email,'Session ended',req);res.status(204).end()}catch(e){next(e)}});
app.post('/api/auth/change-password',auth,csrf,async(req,res,next)=>{try{const {currentPassword,newPassword}=req.body,q=await pool.query('SELECT password_hash FROM app_users WHERE id=$1',[req.auth.user.id]);if(!valid(newPassword))return res.status(400).json({error:'كلمة المرور يجب أن تكون 12 حرفًا على الأقل'});if(!verify(currentPassword,q.rows[0]?.password_hash))return res.status(400).json({error:'كلمة المرور الحالية غير صحيحة'});await pool.query('UPDATE app_users SET password_hash=$1,updated_at=NOW() WHERE id=$2',[hash(newPassword),req.auth.user.id]);await pool.query('DELETE FROM user_sessions WHERE user_id=$1 AND token_hash<>$2',[req.auth.user.id,req.auth.hash]);await audit('PASSWORD_CHANGED',req.auth.user.id,req.auth.user.email,'Own password changed',req);res.status(204).end()}catch(e){next(e)}});
app.get('/api/users',auth,allowed('admin:access'),async(req,res,next)=>{try{const q=await pool.query('SELECT id,email,name,role,is_active,created_at,last_login_at FROM app_users ORDER BY created_at');res.json({users:q.rows.map(x=>({...user(x),isActive:x.is_active,createdAt:x.created_at,lastLoginAt:x.last_login_at}))})}catch(e){next(e)}});
app.post('/api/users',auth,allowed('admin:access'),csrf,async(req,res,next)=>{try{const e=email(req.body.email),role=req.body.role;if(!e||!permissions[role]||!valid(req.body.password))return res.status(400).json({error:'تحقق من البريد والدور وكلمة المرور (12 حرفًا على الأقل)'});const q=await pool.query('INSERT INTO app_users(email,name,role,password_hash) VALUES($1,$2,$3,$4) RETURNING *',[e,String(req.body.name||'').trim()||e,role,hash(req.body.password)]);await audit('USER_CREATED',req.auth.user.id,e,`Role: ${role}`,req);res.status(201).json({user:user(q.rows[0])})}catch(e){if(e.code==='23505')return res.status(409).json({error:'هذا البريد مسجل بالفعل'});next(e)}});
app.patch('/api/users/:id',auth,allowed('admin:access'),csrf,async(req,res,next)=>{try{const {role,isActive}=req.body,id=req.params.id;if(String(id)===String(req.auth.user.id)&&isActive===false)return res.status(400).json({error:'لا يمكنك تعطيل حسابك الحالي'});if(role&&!permissions[role])return res.status(400).json({error:'الدور غير صالح'});const q=await pool.query('UPDATE app_users SET role=COALESCE($1,role),is_active=COALESCE($2,is_active),updated_at=NOW() WHERE id=$3 RETURNING *',[role||null,typeof isActive==='boolean'?isActive:null,id]);if(!q.rows[0])return res.status(404).json({error:'المستخدم غير موجود'});if(isActive===false)await pool.query('DELETE FROM user_sessions WHERE user_id=$1',[id]);await audit('USER_UPDATED',req.auth.user.id,q.rows[0].email,`Role: ${q.rows[0].role}`,req);res.json({user:user(q.rows[0])})}catch(e){next(e)}});
app.post('/api/users/:id/reset-password',auth,allowed('admin:access'),csrf,async(req,res,next)=>{try{if(!valid(req.body.password))return res.status(400).json({error:'كلمة المرور يجب أن تكون 12 حرفًا على الأقل'});const q=await pool.query('UPDATE app_users SET password_hash=$1,updated_at=NOW() WHERE id=$2 RETURNING email',[hash(req.body.password),req.params.id]);if(!q.rows[0])return res.status(404).json({error:'المستخدم غير موجود'});await pool.query('DELETE FROM user_sessions WHERE user_id=$1',[req.params.id]);await audit('PASSWORD_RESET',req.auth.user.id,q.rows[0].email,'Reset by administrator',req);res.status(204).end()}catch(e){next(e)}});
app.get('/api/security-audit',auth,allowed('admin:access'),async(req,res,next)=>{try{const q=await pool.query('SELECT s.*,u.email actor_email FROM security_audit s LEFT JOIN app_users u ON u.id=s.actor_user_id ORDER BY s.created_at DESC LIMIT 100');res.json({events:q.rows})}catch(e){next(e)}});
app.get('/api/health',async(req,res)=>{try{await pool.query('SELECT 1');res.json({ok:true,database:'postgresql'})}catch(e){res.status(503).json({ok:false,error:'Database unavailable'})}});
app.get('/api/state',auth,allowed('state:read'),async(req,res,next)=>{try{const q=await pool.query('SELECT module,record_id,payload FROM app_records ORDER BY updated_at DESC'),state={theme:'light'};for(const m of modules)state[m]=[];for(const r of q.rows)(state[r.module]??=[]).push(r.payload);res.json({hasData:q.rows.length>0,state})}catch(e){next(e)}});
app.post('/api/state',auth,allowed('state:write'),csrf,async(req,res,next)=>{const c=await pool.connect();try{const input=req.body||{};await c.query('BEGIN');for(const m of modules){if(!Array.isArray(input[m]))continue;await c.query('DELETE FROM app_records WHERE module=$1',[m]);for(const payload of input[m])await c.query('INSERT INTO app_records(module,record_id,payload) VALUES($1,$2,$3::jsonb)',[m,String(payload.id||`${m}-${crypto.randomUUID()}`),JSON.stringify(payload)])}await c.query('COMMIT');await audit('STATE_SAVED',req.auth.user.id,req.auth.user.email,'Operational records updated',req);res.json({ok:true,savedAt:new Date().toISOString()})}catch(e){await c.query('ROLLBACK');next(e)}finally{c.release()}});
app.use(express.static(path.join(__dirname,'../frontend')));app.get('/{*splat}',(req,res)=>res.sendFile(path.join(__dirname,'../frontend/index.html')));app.use((e,req,res,next)=>{console.error(e);res.status(500).json({error:'حدث خطأ غير متوقع في الخادم'})});
async function waitForDatabase({maxAttempts=10,baseDelayMs=1000,maxDelayMs=15000}={}){let lastError;for(let attempt=1;attempt<=maxAttempts;attempt++){try{await pool.query('SELECT 1');console.log(`PostgreSQL is ready (attempt ${attempt}/${maxAttempts})`);return}catch(error){lastError=error;const code=error.code||'unknown';console.error(`PostgreSQL connection attempt ${attempt}/${maxAttempts} failed (code: ${code})`);if(attempt===maxAttempts)break;const delay=Math.min(baseDelayMs*2**(attempt-1),maxDelayMs);await new Promise(resolve=>setTimeout(resolve,delay))}}throw new Error(`PostgreSQL did not become ready after ${maxAttempts} attempts: ${lastError?.code||lastError?.message||'unknown connection error'}`)}
async function start(){if(!process.env.DATABASE_URL||!process.env.DATABASE_URL.trim()){throw new Error('DATABASE_URL is missing. In Railway, add a reference to your PostgreSQL service DATABASE_URL variable. Refusing to connect to localhost or start without the production database.')}let databaseHost='configured database';try{databaseHost=new URL(process.env.DATABASE_URL).hostname||databaseHost}catch(_){throw new Error('DATABASE_URL is not a valid PostgreSQL connection URL. Check the Railway variable reference.')}console.log('Connecting to PostgreSQL host:',databaseHost);await waitForDatabase();await pool.query(fs.readFileSync(path.join(__dirname,'../db/schema.sql'),'utf8'));await pool.query('DELETE FROM user_sessions WHERE expires_at<=NOW()');const e=email(process.env.INITIAL_ADMIN_EMAIL),p=process.env.INITIAL_ADMIN_PASSWORD;if(e&&p){if(!valid(p))throw Error('INITIAL_ADMIN_PASSWORD must be 12 characters or more');const q=await pool.query('SELECT id FROM app_users WHERE email=$1',[e]);if(!q.rows[0])await pool.query("INSERT INTO app_users(email,name,role,password_hash) VALUES($1,$2,'admin',$3)",[e,process.env.INITIAL_ADMIN_NAME||'System Administrator',hash(p)])}app.listen(port,()=>console.log(`Waves Knowledge Hub V31 running on port ${port}`))}start().catch(e=>{console.error('Failed to start:',e);process.exit(1)});
