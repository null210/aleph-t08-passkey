import test from 'node:test';
import assert from 'node:assert/strict';

process.env.DB_FILE = 'test-data.json';
const { app } = await import('./server.js');
const srv = app.listen(0);
const base = `http://localhost:${srv.address().port}`;
test.after(async () => { srv.close(); (await import('node:fs')).rmSync('test-data.json', { force: true }); });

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
