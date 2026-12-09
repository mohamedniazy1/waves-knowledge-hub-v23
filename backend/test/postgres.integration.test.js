const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const backendDir = path.resolve(__dirname, '..');
const port = Number(process.env.TEST_PORT || 3210);
const baseUrl = `http://127.0.0.1:${port}`;
const adminEmail = process.env.INITIAL_ADMIN_EMAIL || 'ci-admin@waves.test';
const adminPassword = process.env.INITIAL_ADMIN_PASSWORD || 'Waves-CI-Test-Password-2026!';
let server;
let serverOutput = '';

async function waitForServer(timeoutMs = 25000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (server && server.exitCode !== null) {
      throw new Error(`Backend exited before becoming healthy. Output:\n${serverOutput}`);
    }
    try {
      const response = await fetch(`${baseUrl}/api/health`);
      if (response.ok) return;
    } catch (_) {}
    await new Promise(resolve => setTimeout(resolve, 350));
  }
  throw new Error(`Backend did not become healthy. Output:\n${serverOutput}`);
}

test('PostgreSQL-backed login, CSRF, state persistence and logout', {
  skip: !process.env.DATABASE_URL && 'Set DATABASE_URL to run the PostgreSQL integration test',
  timeout: 45000
}, async t => {
  server = spawn(process.execPath, ['server.js'], {
    cwd: backendDir,
    env: {
      ...process.env,
      PORT: String(port),
      NODE_ENV: 'test',
      OTP_TEST_MODE: 'true',
      INITIAL_ADMIN_EMAIL: adminEmail,
      INITIAL_ADMIN_PASSWORD: adminPassword,
      INITIAL_ADMIN_NAME: 'WAVES CI Admin'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  server.stdout.on('data', chunk => { serverOutput += chunk.toString(); });
  server.stderr.on('data', chunk => { serverOutput += chunk.toString(); });

  try {
    await waitForServer();

    const health = await fetch(`${baseUrl}/api/health`);
    assert.deepEqual(await health.json(), { ok: true, database: 'postgresql' });

    const unauthorized = await fetch(`${baseUrl}/api/state`);
    assert.equal(unauthorized.status, 401);

    const login = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: adminEmail, password: adminPassword })
    });
    assert.equal(login.status, 200);
    const loginData = await login.json();
    assert.equal(loginData.otpRequired, true);
    assert.ok(loginData.challengeId);
    const verifiedLogin = await fetch(`${baseUrl}/api/auth/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: loginData.challengeId, code: '123456' })
    });
    assert.equal(verifiedLogin.status, 200);
    assert.equal((await verifiedLogin.json()).user.role, 'admin');
    const reusedOtp = await fetch(`${baseUrl}/api/auth/verify-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: loginData.challengeId, code: '123456' })
    });
    assert.equal(reusedOtp.status, 401, 'a verified OTP must not be reusable');

    const setCookies = verifiedLogin.headers.getSetCookie();
    const cookiePairs = setCookies.map(value => value.split(';', 1)[0]);
    const sessionCookie = cookiePairs.find(value => value.startsWith('waves_session='));
    const csrfCookie = cookiePairs.find(value => value.startsWith('waves_csrf='));
    assert.ok(sessionCookie, 'login must set an HttpOnly session cookie');
    assert.ok(csrfCookie, 'login must set a CSRF cookie');
    const cookieHeader = [sessionCookie, csrfCookie].join('; ');
    const csrfToken = decodeURIComponent(csrfCookie.slice('waves_csrf='.length));

    const blockedWrite = await fetch(`${baseUrl}/api/state`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ articles: [] })
    });
    assert.equal(blockedWrite.status, 403, 'writes without CSRF token must be rejected');

    const recordId = `ci-integration-${randomUUID()}`;
    const firstPayload = { id: recordId, title: 'PostgreSQL integration record', marker: 'first-write' };
    const write = await fetch(`${baseUrl}/api/state`, {
      method: 'POST',
      headers: {
        Cookie: cookieHeader,
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({ articles: [firstPayload] })
    });
    assert.equal(write.status, 200, await write.text());

    const read = await fetch(`${baseUrl}/api/state`, {
      headers: { Cookie: cookieHeader }
    });
    assert.equal(read.status, 200);
    const readData = await read.json();
    assert.equal(readData.hasData, true);
    assert.ok(readData.state.articles.some(item => item.id === recordId && item.marker === 'first-write'));

    const replacementPayload = { id: recordId, title: 'Updated integration record', marker: 'second-write' };
    const replacement = await fetch(`${baseUrl}/api/state`, {
      method: 'POST',
      headers: {
        Cookie: cookieHeader,
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({ articles: [replacementPayload] })
    });
    assert.equal(replacement.status, 200, await replacement.text());

    const reread = await fetch(`${baseUrl}/api/state`, {
      headers: { Cookie: cookieHeader }
    });
    const rereadData = await reread.json();
    const matching = rereadData.state.articles.filter(item => item.id === recordId);
    assert.equal(matching.length, 1, 'replacing a module must not duplicate its record');
    assert.equal(matching[0].marker, 'second-write');

    // Verify role-based access against the real PostgreSQL-backed API.
    const viewerEmail = `viewer-${randomUUID()}@waves.test`;
    const viewerPassword = 'Viewer-Test-Password-2026!';
    const createViewer = await fetch(`${baseUrl}/api/users`, {
      method: 'POST',
      headers: {
        Cookie: cookieHeader,
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({ email: viewerEmail, name: 'CI Viewer', role: 'viewer', password: viewerPassword })
    });
    const createdViewer = await createViewer.json();
    assert.equal(createViewer.status, 201, JSON.stringify(createdViewer));

    const editorEmail = `editor-${randomUUID()}@waves.test`;
    const editorPassword = 'Editor-Test-Password-2026!';
    const createEditor = await fetch(`${baseUrl}/api/users`, {
      method: 'POST',
      headers: {
        Cookie: cookieHeader,
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({ email: editorEmail, name: 'CI Editor', role: 'editor', password: editorPassword })
    });
    assert.equal(createEditor.status, 201, await createEditor.text());

    async function signIn(email, password) {
      const response = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      assert.equal(response.status, 200);
      const challenge = await response.json();
      assert.equal(challenge.otpRequired, true);
      const verified = await fetch(`${baseUrl}/api/auth/verify-otp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: challenge.challengeId, code: '123456' })
      });
      assert.equal(verified.status, 200);
      const pairs = verified.headers.getSetCookie().map(value => value.split(';', 1)[0]);
      const session = pairs.find(value => value.startsWith('waves_session='));
      const csrf = pairs.find(value => value.startsWith('waves_csrf='));
      assert.ok(session);
      assert.ok(csrf);
      return {
        cookie: [session, csrf].join('; '),
        csrfToken: decodeURIComponent(csrf.slice('waves_csrf='.length))
      };
    }

    const viewer = await signIn(viewerEmail, viewerPassword);
    const viewerRead = await fetch(`${baseUrl}/api/state`, { headers: { Cookie: viewer.cookie } });
    assert.equal(viewerRead.status, 200, 'viewers may read operational state');
    const viewerWrite = await fetch(`${baseUrl}/api/state`, {
      method: 'POST',
      headers: { Cookie: viewer.cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': viewer.csrfToken },
      body: JSON.stringify({ articles: [] })
    });
    assert.equal(viewerWrite.status, 403, 'viewers must not write operational state');
    const viewerAdmin = await fetch(`${baseUrl}/api/users`, { headers: { Cookie: viewer.cookie } });
    assert.equal(viewerAdmin.status, 403, 'viewers must not access user administration');

    const editor = await signIn(editorEmail, editorPassword);
    const editorUsers = await fetch(`${baseUrl}/api/users`, { headers: { Cookie: editor.cookie } });
    assert.equal(editorUsers.status, 403, 'editors must not access user administration');
    const editorWrite = await fetch(`${baseUrl}/api/state`, {
      method: 'POST',
      headers: { Cookie: editor.cookie, 'Content-Type': 'application/json', 'X-CSRF-Token': editor.csrfToken },
      body: JSON.stringify({ articles: [{ id: `editor-${randomUUID()}`, title: 'Editor write allowed' }] })
    });
    assert.equal(editorWrite.status, 200, await editorWrite.text());

    const disableViewer = await fetch(`${baseUrl}/api/users/${createdViewer.user.id}`, {
      method: 'PATCH',
      headers: {
        Cookie: cookieHeader,
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: JSON.stringify({ isActive: false })
    });
    assert.equal(disableViewer.status, 200);
    const disabledViewerRead = await fetch(`${baseUrl}/api/state`, { headers: { Cookie: viewer.cookie } });
    assert.equal(disabledViewerRead.status, 401, 'disabling a user must revoke their active session');

    const logout = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(logout.status, 204);

    const afterLogout = await fetch(`${baseUrl}/api/state`, {
      headers: { Cookie: cookieHeader }
    });
    assert.equal(afterLogout.status, 401);
  } finally {
    if (server && server.exitCode === null) {
      server.kill('SIGTERM');
      await new Promise(resolve => {
        const timeout = setTimeout(resolve, 3000);
        server.once('exit', () => { clearTimeout(timeout); resolve(); });
      });
    }
  }
});
