import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const PORT = process.env.PORT || 3000;
const ORIGIN = process.env.ORIGIN || `http://localhost:${PORT}`;
const RP_ID = new URL(ORIGIN).hostname;
const DB = process.env.DB_FILE || 'data.json';

// shortcut: JSON 파일 저장소, 동시 쓰기·대량 사용자에는 DB로 교체
const db = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, 'utf8')) : { users: {} };
const save = () => fs.writeFileSync(DB, JSON.stringify(db));
const sessions = new Map(); // sid -> { challenge, userId, pending }

const b64 = (u8) => Buffer.from(u8).toString('base64url');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64url'));

export const app = express();
app.set('trust proxy', 1); // 배포 서비스의 프록시 뒤에서 실제 클라이언트 IP를 쓰기 위해
app.use(express.json({ limit: '20kb' }));

const cookieSid = (req) => /(?:^|; )sid=([\w-]+)/.exec(req.headers.cookie || '')?.[1];
function session(req, res) {
  let sid = cookieSid(req);
  if (!sid || !sessions.has(sid)) {
    sid = crypto.randomBytes(24).toString('base64url');
    sessions.set(sid, {});
    res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; SameSite=Strict; Path=/`);
  }
  return sessions.get(sid);
}
const wrap = (fn) => (req, res) =>
  Promise.resolve(fn(req, res)).catch((e) => res.status(400).json({ error: e.message }));
const needLogin = (req, res, next) => {
  const s = sessions.get(cookieSid(req));
  const user = s?.userId && db.users[s.userId];
  if (!user) return res.status(401).json({ error: '로그인이 필요합니다.' });
  req.user = user; req.sess = s; next();
};

const toStored = (info) => ({
  id: info.credential.id, publicKey: b64(info.credential.publicKey),
  counter: info.credential.counter, transports: info.credential.transports,
  name: new Date().toISOString().slice(0, 10) + ' 등록',
});
const regOptions = (user) => generateRegistrationOptions({
  rpName: '박서연 소개', rpID: RP_ID, userName: user.name, userID: unb64(user.id),
  excludeCredentials: user.passkeys.map((p) => ({ id: p.id, transports: p.transports })),
  authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
});
const verifyReg = (response, challenge) => verifyRegistrationResponse({
  response, expectedChallenge: challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
});
const nameTaken = (name) => Object.values(db.users).some((u) => u.name === name);

// 새 계정 등록 (이미 있는 이름은 거절: 로그인 없이 남의 계정에 키를 붙일 수 없다)
app.post('/api/register/options', wrap(async (req, res) => {
  const name = String(req.body.username || '').trim();
  if (!/^[\w가-힣-]{2,20}$/.test(name)) throw new Error('이름은 2~20자의 글자·숫자·_-만 쓸 수 있습니다.');
  if (nameTaken(name)) return res.status(409).json({ error: '이미 있는 이름입니다.' });
  const s = session(req, res);
  s.pending = { id: b64(crypto.randomBytes(16)), name, passkeys: [], note: '' };
  const opts = await regOptions(s.pending);
  s.challenge = opts.challenge;
  res.json(opts);
}));
app.post('/api/register/verify', wrap(async (req, res) => {
  const s = session(req, res);
  const user = s.pending;
  const challenge = s.challenge; s.challenge = null;
  if (!user || !challenge) throw new Error('등록을 처음부터 다시 시작하세요.');
  const { verified, registrationInfo } = await verifyReg(req.body, challenge);
  if (!verified) throw new Error('등록 검증 실패');
  if (nameTaken(user.name)) return res.status(409).json({ error: '이미 있는 이름입니다.' });
  user.passkeys.push(toStored(registrationInfo));
  db.users[user.id] = user; save();
  Object.assign(s, { userId: user.id, pending: null });
  res.json({ ok: true, name: user.name });
}));

// 로그인 (discoverable credential: 이름 입력 없이 패스키만 고른다)
app.post('/api/login/options', wrap(async (req, res) => {
  const s = session(req, res);
  const opts = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: 'preferred' });
  s.challenge = opts.challenge;
  res.json(opts);
}));
// 로그인 실패 5회 제한: 같은 IP에서 5번 실패하면 15분간 잠근다.
// shortcut: 서버 메모리·IP 기준, 서버를 여러 대로 늘리면 공유 저장소(DB/Redis)로 교체
export const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const fails = new Map(); // ip -> { n, until }
const failState = (ip) => {
  const f = fails.get(ip);
  if (f && f.n >= MAX_FAILS && Date.now() >= f.until) fails.delete(ip);
  return fails.get(ip);
};
const addFail = (ip) => {
  const f = fails.get(ip) ?? { n: 0 };
  f.n += 1; f.until = Date.now() + LOCK_MS; fails.set(ip, f);
};

app.post('/api/login/verify', async (req, res) => {
  const ip = req.ip;
  const f = failState(ip);
  if (f && f.n >= MAX_FAILS) {
    return res.status(429).json({ error: `로그인에 ${MAX_FAILS}번 실패해 잠겼습니다. 15분 뒤 다시 시도하세요.` });
  }
  const fail = (code, msg) => {
    addFail(ip);
    const left = MAX_FAILS - fails.get(ip).n;
    res.status(code).json({ error: left > 0 ? `${msg} (남은 시도 ${left}번)` : '로그인에 5번 실패해 15분간 잠겼습니다.' });
  };
  try {
    const s = session(req, res);
    const challenge = s.challenge; s.challenge = null; // 1회용
    const hit = Object.values(db.users)
      .flatMap((u) => u.passkeys.map((p) => [u, p]))
      .find(([, p]) => p.id === req.body.id);
    if (!challenge || !hit) return fail(401, '등록되지 않은 패스키입니다.');
    const [user, pk] = hit;
    const { verified, authenticationInfo } = await verifyAuthenticationResponse({
      response: req.body, expectedChallenge: challenge, expectedOrigin: ORIGIN, expectedRPID: RP_ID,
      credential: { id: pk.id, publicKey: unb64(pk.publicKey), counter: pk.counter, transports: pk.transports },
    });
    if (!verified) return fail(401, '로그인 실패');
    pk.counter = authenticationInfo.newCounter; save();
    fails.delete(ip);
    s.userId = user.id;
    res.json({ ok: true, name: user.name });
  } catch (e) {
    fail(401, '로그인 실패');
  }
});

app.post('/api/logout', (req, res) => {
  sessions.delete(cookieSid(req));
  res.setHeader('Set-Cookie', 'sid=; Max-Age=0; Path=/');
  res.json({ ok: true });
});

// ---- 로그인한 사람만 (서버에서 차단) ----
app.get('/api/me', needLogin, (req, res) => res.json({
  name: req.user.name, note: req.user.note,
  passkeys: req.user.passkeys.map(({ id, name }) => ({ id, name })),
}));
app.put('/api/note', needLogin, (req, res) => {
  req.user.note = String(req.body.note ?? '').slice(0, 2000); save();
  res.json({ ok: true });
});
app.post('/api/passkeys/options', needLogin, wrap(async (req, res) => {
  const opts = await regOptions(req.user);
  req.sess.challenge = opts.challenge;
  res.json(opts);
}));
app.post('/api/passkeys/verify', needLogin, wrap(async (req, res) => {
  const challenge = req.sess.challenge; req.sess.challenge = null;
  if (!challenge) throw new Error('추가 등록을 처음부터 다시 시작하세요.');
  const { verified, registrationInfo } = await verifyReg(req.body, challenge);
  if (!verified) throw new Error('등록 검증 실패');
  req.user.passkeys.push(toStored(registrationInfo)); save();
  res.json({ ok: true });
}));
app.delete('/api/passkeys/:id', needLogin, (req, res) => {
  const { passkeys } = req.user;
  if (!passkeys.some((p) => p.id === req.params.id)) return res.status(404).json({ error: '없는 패스키입니다.' });
  if (passkeys.length < 2) return res.status(409).json({ error: '마지막 패스키는 지울 수 없습니다(잠김 방지).' });
  req.user.passkeys = passkeys.filter((p) => p.id !== req.params.id); save();
  res.json({ ok: true });
});

app.use(express.static('public'));

if (process.argv[1] === fileURLToPath(import.meta.url)) app.listen(PORT, () => console.log(ORIGIN));
