'use strict';
const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');
const passwords = require('./passwords');
const { createLimits } = require('./limits');

const cookie = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };
function parseCookies(header) {
  const result = Object.create(null);
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) result[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return result;
}
function address(value) {
  if (typeof value !== 'string' || value.length > 254) return null;
  const email = value.trim().toLowerCase();
  const [local, domain, ...extra] = email.split('@');
  if (!local || local.length > 64 || !domain || extra.length || !domain.includes('.')) return null;
  if (!/^[a-z0-9_+%.-]+$/.test(local) || /^\.|\.$|\.\./.test(local)) return null;
  return domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? email : null;
}
function profile({ id, email, name, createdAt }) {
  return { id, email, name, createdAt };
}
function expired(session, time) {
  return time - session.last >= 30 * 60000 || time - session.start >= 8 * 3600000;
}
function createApp({ store = createStore(), now = Date.now, log = entry => console.log(JSON.stringify(entry)) } = {}) {
  const app = express();
  const limits = createLimits(now);
  const registrations = createLimits(now);
  app.locals.store = store;
  app.disable('x-powered-by');
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  app.use(['/api/login', '/api/register'], (req, res, next) => {
    if (req.method === 'POST' && !req.is('application/json')) {
      return res.status(415).json({ error: 'JSON required.' });
    }
    next();
  }, express.json({ limit: '10kb' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.post('/api/register', async (req, res) => {
    const { password, name = '' } = req.body || {};
    const email = address(req.body?.email);
    if (!email || !passwords.acceptable(password) || typeof name !== 'string' || name.length > 120) {
      return res.status(400).json({ error: 'Check your name, email and password.' });
    }
    // Charge every valid registration before hashing, regardless of account status.
    const retry = registrations.registration(req.ip);
    if (retry) return res.set('Retry-After', String(retry)).status(429).json({ error: 'Try again later.' });
    const passwordHash = await passwords.hash(password);
    // Check after hashing so concurrent requests cannot replace a stored account.
    if (!store.users.has(email)) {
      store.users.set(email, { id: crypto.randomUUID(), email, name, passwordHash,
        createdAt: new Date(now()).toISOString() });
    }
    res.status(201).json({ message: 'Registration request processed. Please sign in.' });
  });

  let nextSweep = 0;
  app.post('/api/login', async (req, res) => {
    const email = address(req.body?.email);
    const password = req.body?.password;
    if (!email || typeof password !== 'string') return res.status(400).json({ error: 'Invalid input.' });
    const ip = req.ip;
    const audit = event => log({ event, ts: new Date(now()).toISOString(), email, ip });
    function blocked(seconds) {
      audit('login_blocked');
      return res.set('Retry-After', String(seconds)).status(429).json({ error: 'Try again later.' });
    }
    const wait = limits.wait(email, ip);
    if (wait) return blocked(wait);
    const user = store.users.get(email);
    const valid = await passwords.matches(user, password);
    // Another request may have reached the limit while verification ran.
    const pending = limits.wait(email, ip);
    if (pending) return blocked(pending);
    if (!valid) {
      limits.failed(email, ip);
      audit('login_failure');
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    limits.success(email);
    const start = now();
    if (start >= nextSweep) {
      for (const [key, session] of store.sessions) {
        if (expired(session, start)) store.sessions.delete(key);
      }
      nextSweep = start + 60000;
    }
    store.sessions.delete(parseCookies(req.headers.cookie).sid);
    const sid = crypto.randomBytes(32).toString('hex');
    store.sessions.set(sid, { email, start, last: start });
    audit('login_success');
    res.cookie('sid', sid, cookie).json(profile(user));
  });

  app.get('/api/me', (req, res) => {
    const sid = parseCookies(req.headers.cookie).sid;
    const session = store.sessions.get(sid);
    const time = now();
    const user = session && store.users.get(session.email);
    if (!user || expired(session, time)) {
      store.sessions.delete(sid);
      return res.status(401).json({ error: 'Please log in.' });
    }
    session.last = time;
    res.json(profile(user));
  });
  app.post('/api/logout', (req, res) => {
    store.sessions.delete(parseCookies(req.headers.cookie).sid);
    res.clearCookie('sid', cookie).status(204).end();
  });
  app.use((err, req, res, next) => {
    const status = [400, 413, 415].includes(err.status) ? err.status : 500;
    res.status(status).json({ error: status === 500 ? 'Service error.' : 'Invalid request.' });
  });
  return app;
}
module.exports = { createApp, parseCookies };
