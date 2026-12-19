const PORTAL = 'https://portal.example:8443';
const status = (t) => { document.getElementById('status').textContent = t; };
const claims = (t) => {
  try { return JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return null; }
};
// A portal session: a login token, not an API key, not expired.
const valid = (t) => {
  const c = /^[\w-]+\.[\w-]+\.[\w-]+$/.test(t) && claims(t);
  return c && (c.type || 'login') === 'login' && c.session_id !== 'api-key' && c.exp * 1000 > Date.now() ? c : null;
};
const hhmm = (s) => new Date(s * 1000).toTimeString().slice(0, 5);

document.getElementById('use').onclick = async () => {
  let t = '';
  try { t = (await navigator.clipboard.readText()).trim(); } catch (e) { status('Can\'t read the clipboard: ' + e.message); return; }
  const c = valid(t);
  if (!c) { status('No IsardVDI session on the clipboard. Run: isardvdi web pull'); return; }
  await chrome.cookies.set({ url: PORTAL + '/', name: 'isardvdi_session', value: t, path: '/', secure: true, sameSite: 'strict' });
  try { await navigator.clipboard.writeText(''); } catch {}  // don't leave it on the clipboard
  const [tab] = await chrome.tabs.query({ url: PORTAL + '/*' });
  if (tab) await chrome.tabs.update(tab.id, { url: PORTAL + '/desktops', active: true });
  else await chrome.tabs.create({ url: PORTAL + '/desktops' });
  status('Signed in as ' + ((c.data && c.data.name) || 'you') + ', session until ' + hhmm(c.exp) + ' (renewable).');
};

document.getElementById('copy').onclick = async () => {
  const c = await chrome.cookies.get({ url: PORTAL + '/', name: 'isardvdi_session' })
         || await chrome.cookies.get({ url: PORTAL + '/', name: 'authorization' });
  if (!c || !claims(c.value)) { status('No IsardVDI session in this browser: sign in to the portal first.'); return; }
  await navigator.clipboard.writeText(c.value);
  status('Copied. Now run: isardvdi web push (and paste it if asked). Copy something else afterwards.');
};
