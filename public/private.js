const $ = (id) => document.getElementById(id);
const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;
const say = (t) => { $('msg').textContent = t; };

async function api(path, method = 'GET', body) {
  const r = await fetch('/api/' + path, {
    method, headers: { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || '요청 실패'), { status: r.status });
  return j;
}
const run = (fn) => async () => {
  try { say(''); await fn(); } catch (e) { say(e.name === 'NotAllowedError' ? '취소되었습니다.' : e.message); }
};

async function refresh() {
  try {
    const me = await api('me');
    $('who').textContent = me.name; $('note').value = me.note;
    $('keys').replaceChildren(...me.passkeys.map((k) => {
      const li = document.createElement('li');
      const b = document.createElement('button');
      b.textContent = '삭제';
      b.onclick = run(async () => {
        await api('passkeys/' + encodeURIComponent(k.id), 'DELETE');
        await refresh(); say('삭제했습니다.');
      });
      li.append(k.name, b); return li;
    }));
    $('in').hidden = false; $('out').hidden = true;
  } catch (e) {
    if (e.status !== 401) say(e.message);
    $('in').hidden = true; $('out').hidden = false;
  }
}

$('register').onclick = run(async () => {
  const opts = await api('register/options', 'POST', { username: $('name').value });
  await api('register/verify', 'POST', await startRegistration({ optionsJSON: opts }));
  await refresh();
});
$('login').onclick = run(async () => {
  const opts = await api('login/options', 'POST');
  await api('login/verify', 'POST', await startAuthentication({ optionsJSON: opts }));
  await refresh();
});
$('logout').onclick = run(async () => { await api('logout', 'POST'); await refresh(); });
$('saveNote').onclick = run(async () => { await api('note', 'PUT', { note: $('note').value }); say('저장했습니다.'); });
$('addKey').onclick = run(async () => {
  const opts = await api('passkeys/options', 'POST');
  await api('passkeys/verify', 'POST', await startRegistration({ optionsJSON: opts }));
  await refresh(); say('패스키를 추가했습니다.');
});
refresh();
