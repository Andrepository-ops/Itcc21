require('dotenv').config();
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const session = require('express-session');
const nodemailer = require('nodemailer');

const {
  PORT = 3000,
  APP_USERNAME = 'ITCC22.1A',
  APP_PASSWORD = 'cyberops',
  OTP_EMAIL, // the email address that receives the one-time codes
  SMTP_HOST,
  SMTP_PORT = 587,
  SMTP_USER,
  SMTP_PASS,
  SMTP_FROM,
  RESEND_API_KEY, // HTTPS email API (works on Render, where SMTP ports are blocked)
  RESEND_FROM = 'Secure Access <onboarding@resend.dev>',
  SESSION_SECRET = crypto.randomBytes(32).toString('hex'),
} = process.env;

const OTP_TTL_MS = 5 * 60 * 1000;
const RESEND_COOLDOWN_MS = 30 * 1000;
const MAX_OTP_ATTEMPTS = 5;
const MAX_LOGIN_FAILS = 5;
const LOCK_MS = 5 * 60 * 1000;

const smtpReady = Boolean(RESEND_API_KEY || (SMTP_HOST && SMTP_USER && SMTP_PASS));
const transporter = (!RESEND_API_KEY && smtpReady)
  ? nodemailer.createTransport({
      host: SMTP_HOST,
      port: Number(SMTP_PORT),
      secure: Number(SMTP_PORT) === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASS },
    })
  : null;

const sendLog = new Map(); // ip -> timestamps
const SEND_LIMIT = 5, SEND_WINDOW_MS = 15 * 60 * 1000;
function sendAllowed(ip) {
  const now = Date.now();
  const arr = (sendLog.get(ip) || []).filter((t) => now - t < SEND_WINDOW_MS);
  if (arr.length >= SEND_LIMIT) { sendLog.set(ip, arr); return false; }
  arr.push(now); sendLog.set(ip, arr); return true;
}

const safeEqual = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};
const hashCode = (code, salt) =>
  crypto.createHash('sha256').update(salt + code).digest('hex');

const maskEmail = (e) => {
  if (!e) return 'your email';
  const [u, d] = e.split('@');
  return u.slice(0, 2) + '•'.repeat(Math.max(u.length - 2, 2)) + '@' + d;
};

async function sendOtp(req) {
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const salt = crypto.randomBytes(8).toString('hex');
  req.session.otp = {
    hash: hashCode(code, salt),
    salt,
    expires: Date.now() + OTP_TTL_MS,
    attempts: 0,
    sentAt: Date.now(),
  };

  const to = req.session.email;
  if (RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: RESEND_FROM,
        to: [to],
        subject: 'Your verification code',
        text: `Your one-time code is ${code}. It expires in 5 minutes. If you did not try to sign in, ignore this email.`,
      }),
    });
    if (!r.ok) throw new Error(`Resend ${r.status}: ${await r.text()}`);
  } else if (transporter) {
    await transporter.sendMail({
      from: SMTP_FROM || SMTP_USER,
      to,
      subject: 'Your verification code',
      text: `Your one-time code is ${code}. It expires in 5 minutes. If you did not try to sign in, ignore this email.`,
      html: `<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto">
        <h2 style="margin:0 0 8px">Verification code</h2>
        <p style="color:#555">Use this code to finish signing in:</p>
        <p style="font-size:34px;letter-spacing:8px;font-weight:700;margin:16px 0">${code}</p>
        <p style="color:#777;font-size:13px">Expires in 5 minutes. If this wasn't you, ignore this email.</p></div>`,
    });
  } else {
    // Development fallback: no SMTP configured, print the code to the server console.
    console.log(`\n[DEV] SMTP not configured. OTP code: ${code}\n`);
  }
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'strict', secure: 'auto', maxAge: 30 * 60 * 1000 },
  })
);

// Step 1: username + password
app.post('/api/login', async (req, res) => {
  const s = req.session;
  if (s.lockedUntil && s.lockedUntil > Date.now()) {
    return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  }
  const { username = '', password = '', email = '' } = req.body || {};
  const ok = safeEqual(username, APP_USERNAME) & safeEqual(password, APP_PASSWORD);
  if (!ok) {
    s.fails = (s.fails || 0) + 1;
    if (s.fails >= MAX_LOGIN_FAILS) {
      s.lockedUntil = Date.now() + LOCK_MS;
      s.fails = 0;
    }
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  s.fails = 0;
  const addr = String(email).trim().toLowerCase();
  if (addr.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(addr)) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  if (!sendAllowed(req.ip)) {
    return res.status(429).json({ error: 'Too many codes requested. Try again in 15 minutes.' });
  }
  s.email = addr;
  s.pending = true; // password OK, awaiting OTP
  s.authed = false;
  try {
    await sendOtp(req);
    res.json({ step: 'otp', sentTo: maskEmail(s.email), dev: !smtpReady });
  } catch (err) {
    console.error('Email send failed:', err.message);
    s.pending = false;
    res.status(502).json({ error: 'Could not send the verification email. Try again.' });
  }
});

// Step 2: verify OTP
app.post('/api/verify', (req, res) => {
  const s = req.session;
  if (!s.pending || !s.otp) return res.status(401).json({ error: 'Please sign in first.' });
  const { code = '' } = req.body || {};
  const otp = s.otp;
  if (Date.now() > otp.expires) {
    s.otp = null;
    return res.status(410).json({ error: 'Code expired. Request a new one.' });
  }
  otp.attempts += 1;
  if (otp.attempts > MAX_OTP_ATTEMPTS) {
    s.otp = null;
    s.pending = false;
    return res.status(429).json({ error: 'Too many wrong codes. Sign in again.' });
  }
  if (!/^\d{6}$/.test(code) || !safeEqual(hashCode(code, otp.salt), otp.hash)) {
    return res.status(401).json({
      error: `Incorrect code. ${MAX_OTP_ATTEMPTS - otp.attempts} attempt(s) left.`,
    });
  }
  s.otp = null;
  s.pending = false;
  s.authed = true;
  res.json({ ok: true });
});

app.post('/api/resend', async (req, res) => {
  const s = req.session;
  if (!s.pending) return res.status(401).json({ error: 'Please sign in first.' });
  if (s.otp && Date.now() - s.otp.sentAt < RESEND_COOLDOWN_MS) {
    return res.status(429).json({ error: 'Please wait before requesting another code.' });
  }
  if (!sendAllowed(req.ip)) {
    return res.status(429).json({ error: 'Too many codes requested. Try again in 15 minutes.' });
  }
  try {
    await sendOtp(req);
    res.json({ ok: true });
  } catch (err) {
    console.error('Email send failed:', err.message);
    res.status(502).json({ error: 'Could not send the verification email.' });
  }
});

app.get('/api/me', (req, res) => {
  if (!req.session.authed) return res.status(401).json({ authed: false });
  res.json({ authed: true, username: APP_USERNAME });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(smtpReady ? `OTP emails are sent to the address entered at login` : 'SMTP not configured: OTP codes print in this console.');
});
