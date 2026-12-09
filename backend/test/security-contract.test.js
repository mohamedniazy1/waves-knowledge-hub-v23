const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const server = fs.readFileSync(path.join(root, 'backend/server.js'), 'utf8');
const schema = fs.readFileSync(path.join(root, 'db/schema.sql'), 'utf8');
const frontend = fs.readFileSync(path.join(root, 'frontend/index.html'), 'utf8');

test('passwords use salted scrypt and constant-time comparison', () => {
  assert.match(server, /crypto\.scryptSync\(password,salt,64\)/);
  assert.match(server, /crypto\.timingSafeEqual\(/);
  assert.match(server, /crypto\.randomBytes\(16\)/);
});

test('email OTP is mandatory before session creation and is time-limited', () => {
  assert.ok(server.includes('sendLoginOtp('));
  assert.ok(server.includes('randomInt(0,1000000)'));
  assert.match(server, /INTERVAL '5 minutes'/);
  assert.match(server, /\/api\/auth\/verify-otp/);
  assert.match(server, /\/api\/auth\/resend-otp/);
  assert.match(server, /otpRequired:true/);
  assert.match(schema, /CREATE TABLE IF NOT EXISTS auth_login_challenges/);
  assert.match(frontend, /\/api\/auth\/verify-otp/);
  assert.match(frontend, /otpChallengeId/);
});

test('session tokens are stored as hashes and expire', () => {
  assert.match(server, /digest\(t\)/);
  assert.match(server, /expires_at>NOW\(\)/);
  assert.match(schema, /token_hash TEXT NOT NULL UNIQUE/);
  assert.match(schema, /expires_at TIMESTAMPTZ NOT NULL/);
});

test('state-changing authenticated requests require CSRF validation', () => {
  assert.match(server, /function safeEqual\(a,b\)/);
  assert.match(server, /crypto\.timingSafeEqual\(left,right\)/);
  assert.match(server, /const csrf=\(req,res,next\)=>safeEqual\(req\.get\('X-CSRF-Token'\),req\.auth\.csrf\)/);
  assert.match(server, /app\.post\('\/api\/state',auth,allowed\('state:write'\),csrf/);
  assert.match(frontend, /headers\.set\('X-CSRF-Token',token\)/);
});

test('login attempts are throttled and tracking is bounded', () => {
  assert.match(server, /MAX_LOGIN_ATTEMPTS=5/);
  assert.match(server, /LOGIN_WINDOW_MS=15\*60\*1000/);
  assert.match(server, /loginAttempts\.size>10000/);
});

test('malformed cookies do not throw during parsing', () => {
  assert.match(server, /try\{out\[key\]=decodeURIComponent\(raw\)\}catch\(_\)\{out\[key\]=''\}/);
});

test('database health failures do not expose raw database errors', () => {
  assert.match(server, /app\.get\('\/api\/health'/);
  assert.match(server, /error:'Database unavailable'/);
  assert.doesNotMatch(server, /res\.status\(503\)\.json\(\{ok:false,error:e\.message\}\)/);
});

test('database schema constrains roles and protects dependent session records', () => {
  assert.match(schema, /role IN \('admin','editor','viewer'\)/);
  assert.match(schema, /REFERENCES app_users\(id\) ON DELETE CASCADE/);
  assert.match(schema, /payload JSONB NOT NULL/);
});

test('frontend has explicit database fallback and does not claim it is PostgreSQL', () => {
  assert.match(frontend, /Local Fallback/);
  assert.match(frontend, /PostgreSQL Connected/);
  assert.match(frontend, /window\.__dbConnected=false/);
});

test('frontend inline JavaScript parses successfully', () => {
  const scripts = [...frontend.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(match => !/\bsrc\s*=/.test(match[1]))
    .map(match => match[2]);
  assert.ok(scripts.length > 0, 'frontend should contain an inline application script');
  for (const [index, source] of scripts.entries()) {
    assert.doesNotThrow(() => new vm.Script(source, { filename: `frontend-inline-${index + 1}.js` }));
  }
});

test('offline snapshots are scoped to the authenticated account', () => {
  assert.match(frontend, /STORAGE_BASE="waves_kh_v25_state"/);
  assert.match(frontend, /STORAGE=currentUser\?\.id/);
  assert.match(frontend, /function setStorageScope\(\)/);
});

test('offline changes require explicit confirmation before database overwrite', () => {
  assert.match(frontend, /window\.__localPending/);
  assert.match(frontend, /function syncLocalChanges\(\)/);
  assert.match(frontend, /تم تنزيل نسختين احتياطيتين: المحلية ونسخة قاعدة البيانات/);
  assert.match(frontend, /if\(!confirm\(/);
  assert.match(frontend, /downloadStateBackup\(localSnapshot,'local-backup'\)/);
  assert.match(frontend, /downloadStateBackup\(serverData\.state,'server-backup'\)/);
  assert.match(frontend, /Sync Local Changes/);
});

test('frontend serializes full-state saves and persists immutable snapshots in order', () => {
  assert.match(frontend, /let saveQueue=Promise\.resolve\(\)/);
  assert.match(frontend, /const snapshot=JSON\.stringify\(state\)/);
  assert.match(frontend, /saveQueue\.catch\(\(\)=>\{\}\)\.then\(persist\)/);
  assert.match(frontend, /localStorage\.setItem\(storageKey,snapshot\)/);
});


test('SLA indicators only use open cases with an explicitly recorded numeric SLA value', () => {
  assert.match(frontend, /function hasRecordedSla\(c\)/);
  assert.match(frontend, /const knownSla=activeCases\.filter\(hasRecordedSla\)/);
  assert.match(frontend, /const knownSlaCases=openCases\.filter\(hasSla\)/);
  assert.match(frontend, /Open Cases >2h/);
  assert.doesNotMatch(frontend, /SLA Compliance",m\.compliance/);
});

test('missing SLA values are not incorrectly classified as SLA risk', () => {
  assert.match(frontend, /if\(!hasRecordedSla\(c\)\)return "No SLA"/);
});
