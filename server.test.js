import test from 'node:test';
import assert from 'node:assert/strict';


process.env.SESSION_SECRET = 'test-secret';
const { app } = await import('./server.js');
const { query } = await import('./db.js');
const { createHmac } = await import('node:crypto');
const srv = app.listen(0);
const base = `http://localhost:${srv.address().port}`;
test.after(() => srv.close());

test('공개 페이지는 로그인 없이 열린다', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
});

test('비공개 API는 로그인 없이 모두 401', async () => {
  for (const [m, p] of [['GET', 'me'], ['PUT', 'note'], ['POST', 'passkeys/options'], ['POST', 'passkeys/verify'], ['DELETE', 'passkeys/x']]) {
    const r = await fetch(`${base}/api/${p}`, { method: m, headers: { 'Content-Type': 'application/json' }, body: m === 'GET' || m === 'DELETE' ? undefined : '{}' });
    assert.equal(r.status, 401, `${m} ${p}`);
  }
});

test('위조 쿠키로도 401', async () => {
  const r = await fetch(base + '/api/me', { headers: { cookie: 'sid=forged' } });
  assert.equal(r.status, 401);
});

test('로그인 5번 실패하면 6번째는 429로 잠긴다', async () => {
  const bad = () => fetch(base + '/api/login/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"id":"nope"}' });
  for (let i = 0; i < 5; i++) assert.equal((await bad()).status, 401, `시도 ${i + 1}`);
  assert.equal((await bad()).status, 429);
});

test('로그인한 사용자는 자기 정보와 메모를 읽고 쓴다 (next 회귀 방지)', async () => {
  await query("insert into users(id, name) values('u1','tester')");
  await query("insert into passkeys(id,user_id,public_key,counter,transports,name) values('k1','u1','x',0,null,'k')");
  const p = Buffer.from(JSON.stringify({ u: 'u1', exp: Date.now() + 60000 })).toString('base64url');
  const cookie = `s=${p}.${createHmac('sha256', 'test-secret').update(p).digest('base64url')}`;
  const h = { cookie, 'Content-Type': 'application/json' };
  const me = await fetch(base + '/api/me', { headers: h });
  assert.equal(me.status, 200);
  assert.equal((await me.json()).name, 'tester');
  assert.equal((await fetch(base + '/api/note', { method: 'PUT', headers: h, body: '{"note":"hi"}' })).status, 200);
  assert.equal((await (await fetch(base + '/api/me', { headers: h })).json()).note, 'hi');
  assert.equal((await fetch(base + '/api/passkeys/k1', { method: 'DELETE', headers: h })).status, 409); // 마지막 1개
});
