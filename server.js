import express from 'express';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { query } from './db.js';

const PORT = process.env.PORT || 3000;
const ORIGIN = process.env.ORIGIN
  || (process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : `http://localhost:${PORT}`);
const RP_ID = new URL(ORIGIN).hostname;
const SECURE = ORIGIN.startsWith('https') ? '; Secure' : '';

if (process.env.VERCEL && !process.env.SESSION_SECRET) throw new Error('SESSION_SECRET 환경변수가 필요합니다.');
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const b64 = (u8) => Buffer.from(u8).toString('base64url');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64url'));

export const app = express();
export default app; // Vercel이 server.js를 Express 진입점으로 자동 인식한다
app.set('trust proxy', 1); // 배포 서비스의 프록시 뒤에서 실제 클라이언트 IP를 쓰기 위해
app.use(express.json({ limit: '20kb' }));

// ---- 세션: 서버에 저장하지 않는 서명 쿠키 (서버리스라 메모리를 믿을 수 없다) ----
// shortcut: 로그아웃은 쿠키를 지울 뿐 이미 복사된 쿠키를 무효화하진 못함(만료 1시간), 필요하면 DB 세션으로 교체
const SESS_MS = 60 * 60 * 1000;
const sign = (p) => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
function readSess(req) {
  const raw = /(?:^|; )s=([\w.-]+)/.exec(req.headers.cookie || '')?.[1];
  const [p, m] = (raw || '').split('.');
  if (!p || !m) return {};
  const want = Buffer.from(sign(p)); const got = Buffer.from(m);
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return {};
  try {
    const s = JSON.parse(Buffer.from(p, 'base64url').toString());
    return s.exp > Date.now() ? s : {};
  } catch { return {}; }
}
function writeSess(res, s) {
  const p = b64(JSON.stringify({ ...s, exp: Date.now() + SESS_MS }));
  res.setHeader('Set-Cookie', `s=${p}.${sign(p)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESS_MS / 1000}${SECURE}`);
}

const wrap = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch((e) => res.status(400).json({ error: e.message }));

const getUser = async (id) => {
  const u = (await query('select id, name, note from users where id=$1', [id])).rows[0];
  if (!u) return null;
  u.passkeys = (await query('select id, name from passkeys where user_id=$1 order by name, id', [id])).rows;
  return u;
};
const needLogin = wrap(async (req, res, next) => {
  const s = readSess(req);
  const user = s.u && await getUser(s.u);
  if (!user) return res.status(401).json({ error: '로그인이 필요합니다.' });
  req.user = user; req.sess = s; next();
});
const guard = (fn) => [needLogin, wrap(fn)];

const insertPasskey = (userId, info) => query(
  'insert into passkeys(id, user_id, public_key, counter, transports, name) values($1,$2,$3,$4,$5,$6)',
  [info.credential.id, userId, b64(info.credential.publicKey), info.credential.counter,
    JSON.stringify(info.credential.transports ?? null), new Date().toISOString().slice(0, 10) + ' 등록'],
);
const regOptions = async (user) => {
  const keys = (await query('select id, transports from passkeys where user_id=$1', [user.id])).rows;
  return generateRegistrationOptions({
    rpName: '박서연 소개', rpID: RP_ID, userName: user.name, userID: unb64(user.id),
    excludeCredentials: keys.map((k) => ({ id: k.id, transports: k.transports ?? undefined })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
  });
};
const verifyReg = (response, challenge) => verifyRegistrationResponse({
  response, expectedChallenge: challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
});
const nameTaken = async (name) => (await query('select 1 from users where name=$1', [name])).rows.length > 0;

// 새 계정 등록 (이미 있는 이름은 거절: 로그인 없이 남의 계정에 키를 붙일 수 없다)
app.post('/api/register/options', wrap(async (req, res) => {
  const name = String(req.body.username || '').trim();
  if (!/^[\w가-힣-]{2,20}$/.test(name)) throw new Error('이름은 2~20자의 글자·숫자·_-만 쓸 수 있습니다.');
  if (await nameTaken(name)) return res.status(409).json({ error: '이미 있는 이름입니다.' });
  const pending = { id: b64(crypto.randomBytes(16)), name };
  const opts = await regOptions(pending);
  writeSess(res, { pending, c: opts.challenge });
  res.json(opts);
}));
app.post('/api/register/verify', wrap(async (req, res) => {
  const { pending, c } = readSess(req);
  if (!pending || !c) throw new Error('등록을 처음부터 다시 시작하세요.');
  const { verified, registrationInfo } = await verifyReg(req.body, c);
  if (!verified) throw new Error('등록 검증 실패');
  try {
    await query('insert into users(id, name) values($1,$2)', [pending.id, pending.name]);
  } catch { return res.status(409).json({ error: '이미 있는 이름입니다.' }); }
  await insertPasskey(pending.id, registrationInfo);
  writeSess(res, { u: pending.id });
  res.json({ ok: true, name: pending.name });
}));

// 로그인 실패 5회 제한: 같은 IP에서 5번 실패하면 15분간 잠근다(DB에 저장해 서버리스 인스턴스끼리 공유).
// shortcut: IP 기준이라 같은 공유기를 쓰는 사람끼리 영향, 계정 단위 제한이 필요하면 추가
export const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
async function failCount(ip) {
  const f = (await query('select n, until_ts from fails where ip=$1', [ip])).rows[0];
  if (!f) return 0;
  if (Date.now() >= Number(f.until_ts)) { await query('delete from fails where ip=$1', [ip]); return 0; }
  return f.n;
}
const addFail = async (ip) => (await query(
  `insert into fails(ip, n, until_ts) values($1,1,$2)
   on conflict(ip) do update set n=fails.n+1, until_ts=$2 returning n`,
  [ip, Date.now() + LOCK_MS],
)).rows[0].n;

// 로그인 (discoverable credential: 이름 입력 없이 패스키만 고른다)
app.post('/api/login/options', wrap(async (req, res) => {
  const opts = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: 'preferred' });
  writeSess(res, { c: opts.challenge });
  res.json(opts);
}));
app.post('/api/login/verify', async (req, res) => {
  const ip = req.ip;
  try {
    if (await failCount(ip) >= MAX_FAILS) {
      return res.status(429).json({ error: `로그인에 ${MAX_FAILS}번 실패해 잠겼습니다. 15분 뒤 다시 시도하세요.` });
    }
    const fail = async (msg) => {
      const left = MAX_FAILS - await addFail(ip);
      res.status(401).json({ error: left > 0 ? `${msg} (남은 시도 ${left}번)` : '로그인에 5번 실패해 15분간 잠겼습니다.' });
    };
    const { c } = readSess(req);
    writeSess(res, {}); // 챌린지는 1회용
    const pk = (await query('select * from passkeys where id=$1', [String(req.body.id)])).rows[0];
    if (!c || !pk) return await fail('등록되지 않은 패스키입니다.');
    let info;
    try {
      info = await verifyAuthenticationResponse({
        response: req.body, expectedChallenge: c, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
        credential: { id: pk.id, publicKey: unb64(pk.public_key), counter: Number(pk.counter), transports: pk.transports ?? undefined },
      });
    } catch { return await fail('로그인 실패'); }
    if (!info.verified) return await fail('로그인 실패');
    await query('update passkeys set counter=$1 where id=$2', [info.authenticationInfo.newCounter, pk.id]);
    await query('delete from fails where ip=$1', [ip]);
    writeSess(res, { u: pk.user_id });
    const user = await getUser(pk.user_id);
    res.json({ ok: true, name: user.name });
  } catch (e) {
    res.status(500).json({ error: '서버 오류' });
  }
});

app.post('/api/logout', (req, res) => {
  res.setHeader('Set-Cookie', `s=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict${SECURE}`);
  res.json({ ok: true });
});

// ---- 로그인한 사람만 (서버에서 차단) ----
app.get('/api/me', ...guard((req, res) => res.json({
  name: req.user.name, note: req.user.note, passkeys: req.user.passkeys,
})));
app.put('/api/note', ...guard(async (req, res) => {
  await query('update users set note=$1 where id=$2', [String(req.body.note ?? '').slice(0, 2000), req.user.id]);
  res.json({ ok: true });
}));
app.post('/api/passkeys/options', ...guard(async (req, res) => {
  const opts = await regOptions(req.user);
  writeSess(res, { u: req.user.id, c: opts.challenge });
  res.json(opts);
}));
app.post('/api/passkeys/verify', ...guard(async (req, res) => {
  if (!req.sess.c) throw new Error('추가 등록을 처음부터 다시 시작하세요.');
  const { verified, registrationInfo } = await verifyReg(req.body, req.sess.c);
  if (!verified) throw new Error('등록 검증 실패');
  await insertPasskey(req.user.id, registrationInfo);
  writeSess(res, { u: req.user.id });
  res.json({ ok: true });
}));
app.delete('/api/passkeys/:id', ...guard(async (req, res) => {
  const { passkeys } = req.user;
  if (!passkeys.some((p) => p.id === req.params.id)) return res.status(404).json({ error: '없는 패스키입니다.' });
  if (passkeys.length < 2) return res.status(409).json({ error: '마지막 패스키는 지울 수 없습니다(잠김 방지).' });
  await query('delete from passkeys where id=$1 and user_id=$2', [req.params.id, req.user.id]);
  res.json({ ok: true });
}));

app.use(express.static(fileURLToPath(new URL('./public', import.meta.url))));

if (process.argv[1] === fileURLToPath(import.meta.url)) app.listen(PORT, () => console.log(ORIGIN));
