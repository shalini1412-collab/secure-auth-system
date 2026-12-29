const $ = id => document.getElementById(id);
const views = ['login', 'register', 'forgot', 'reset', 'dash'];
const show = v => { views.forEach(x => $(x).hidden = x !== v); $('msg').textContent = ''; };
const say = (text, ok) => { $('msg').textContent = text; $('msg').className = ok ? 'ok' : 'bad'; };
async function api(path, body) {
  const res = await fetch('/api/' + path, body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({ message: 'Too many requests or server error' }));
  return { ok: res.ok, data };
}
async function dashboard() {
  const { ok, data } = await api('me');
  if (!ok) return false;
  show('dash');
  $('who').textContent = `Logged in as ${data.email} (${data.role})`;
  $('users').hidden = data.role !== 'admin';
  $('list').replaceChildren();
  return true;
}
document.querySelectorAll('form').forEach(f => f.onsubmit = async e => {
  e.preventDefault();
  const { ok, data } = await api(f.id, Object.fromEntries(new FormData(f)));
  if (!ok) return say(data.message);
  const email = f.elements.email.value;
  f.reset();
  if (f.id === 'login') return dashboard();
  const next = f.id === 'forgot' ? 'reset' : 'login';
  show(next);
  $(next).elements.email.value = email;
  say(data.message, true);
});
document.querySelectorAll('a').forEach(a => a.onclick = e => { e.preventDefault(); show(a.hash.slice(1)); });
$('users').onclick = async () => {
  const { ok, data } = await api('admin/users');
  if (!ok) return say(data.message);
  $('list').replaceChildren(...data.map(u => Object.assign(document.createElement('li'), { textContent: `${u.email} (${u.role})` })));
};
$('logout').onclick = async () => { await api('logout', {}); show('login'); say('Logged out', true); };
dashboard();