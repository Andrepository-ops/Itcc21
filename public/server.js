const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const USERNAME = 'ITCC22.1A';
const PASSWORD = 'cyberops';
const { BREVO_API_KEY, SENDER_EMAIL, OTP_TO, PORT = 3000 } = process.env;
const canSend = Boolean(BREVO_API_KEY && SENDER_EMAIL);

const sessions = new Map();
let fails = 0, lockedUntil = 0, lastSent = 0;

const same = (a, b) => crypto.timingSafeEqual(
  crypto.createHash('sha256').update(String(a)).digest(),
  crypto.createHash('sha256').update(String(b)).digest());

async function sendCode(s) {
  if (Date.now() - lastSent < 30000) throw [429, 'Wait 30 seconds before asking for another code.'];
  lastSent = Date.now();
  s.code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  s.expires = Date.now() + 5 * 60000;
  s.tries = 0;
  if (!canSend) return console.log('OTP code:', s.code);
  try {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sender: { email: SENDER_EMAIL, name: 'Secure Access' }, to: [{ email: s.email }],
        subject: 'Your verification code', textContent: `Your code is ${s.code}. It expires in 5 minutes.` }),
      signal: AbortSignal.timeout(10000)
    });
    if (!r.ok) throw new Error(`Brevo ${r.status}: ${await r.text()}`);
  } catch (e) {
    console.error(e.message);
    lastSent = 0;
    throw [502, 'Could not send the email. Check the server logs.'];
  }
}

const routes = {
  async login(body, s, res) {
    if (Date.now() < lockedUntil) throw [429, 'Too many attempts. Try again in a minute.'];
    const okUser = same(body.username, USERNAME), okPass = same(body.password, PASSWORD);
    if (!okUser || !okPass) {
      if (++fails >= 5) { fails = 0; lockedUntil = Date.now() + 60000; }
      throw [401, 'Wrong username or password.'];
    }
    fails = 0;
    const email = OTP_TO || String(body.email || '').trim();
    if (!/^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/.test(email)) throw [400, 'Enter a valid email address.'];
    const id = crypto.randomBytes(32).toString('hex');
    const session = { email, verified: false };
    await sendCode(session);
    sessions.set(id, session);
    res.setHeader('Set-Cookie', `sid=${id}; HttpOnly; SameSite=Strict; Path=/`);
    return { sentTo: email, dev: !canSend };
  },
  async resend(body, s) {
    if (!s || s.verified) throw [401, 'Sign in again.'];
    await sendCode(s);
    return {};
  },
  async verify(body, s) {
    if (!s || !s.code) throw [401, 'Sign in again.'];
    if (Date.now() > s.expires) throw [401, 'Code expired. Resend a new one.'];
    if (++s.tries > 5) throw [429, 'Too many tries. Resend a new code.'];
    if (!same(body.code, s.code)) throw [401, 'Wrong code.'];
    s.verified = true;
    delete s.code;
    return {};
  },
  async logout(body, s, res, id) {
    sessions.delete(id);
    res.setHeader('Set-Cookie', 'sid=; Max-Age=0; Path=/');
    return {};
  }
};

// The only other files the browser may download
const FILES = {
  '/christmas.js': 'text/javascript; charset=utf-8',
  '/christmas.jpg': 'image/jpeg',
  '/music.mp3': 'audio/mpeg'
};

const json = (res, status, data) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
};

http.createServer(async (req, res) => {
  const id = /(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || '')?.[1];
  const s = sessions.get(id);
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
  }
  if (req.method === 'GET' && Object.hasOwn(FILES, req.url)) {
    const file = path.join(__dirname, req.url);
    if (!fs.existsSync(file)) return json(res, 404, {});
    res.writeHead(200, { 'Content-Type': FILES[req.url] });
    return res.end(fs.readFileSync(file));
  }
  if (req.method === 'GET' && req.url === '/api/me') {
    return s?.verified ? json(res, 200, { username: USERNAME }) : json(res, 401, {});
  }
  const name = req.url.replace('/api/', '');
  if (req.method !== 'POST' || !Object.hasOwn(routes, name)) return json(res, 404, {});
  try {
    let raw = '';
    for await (const chunk of req) {
      raw += chunk;
      if (raw.length > 10000) throw [413, 'Request too large.'];
    }
    json(res, 200, await routes[name](JSON.parse(raw || '{}') || {}, s, res, id));
  } catch (e) {
    if (Array.isArray(e)) return json(res, e[0], { error: e[1] });
    json(res, 400, { error: 'Bad request.' });
  }
}).listen(PORT, () => console.log(`Open http://localhost:${PORT}`));
