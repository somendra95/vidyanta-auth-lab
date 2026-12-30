'use strict';
const argon2 = require('argon2');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const common = new Set(fs.readFileSync(path.join(__dirname, '../data/common-passwords.txt'), 'utf8')
  .split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(s => s && !s.startsWith('#')));

function acceptable(password) {
  if (typeof password !== 'string') return false;
  const length = Array.from(password).length;
  return length >= 12 && length <= 128 && !common.has(password.toLowerCase());
}

function hash(password) {
  return argon2.hash(password, {
    type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1
  });
}

// Pay the verification cost even when the email is unknown.
let dummy;
async function matches(user, password) {
  dummy ??= hash(randomBytes(32));
  const fallback = await dummy;
  const valid = await argon2.verify(user?.passwordHash ?? fallback, password);
  return Boolean(user) && valid;
}
module.exports = { acceptable, hash, matches };
