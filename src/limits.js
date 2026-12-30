'use strict';
const windowMs = 15 * 60 * 1000;

function createLimits(now) {
  const buckets = new Map();
  let nextSweep = 0;
  function wait(email, ip) {
    const time = now();
    if (time >= nextSweep) {
      for (const [key, item] of buckets) {
        if (item.last + windowMs <= time) buckets.delete(key);
      }
      nextSweep = time + 60000;
    }
    const until = Math.max(buckets.get('account:' + email)?.until || 0,
                           buckets.get('ip:' + ip)?.until || 0);
    return Math.max(0, Math.ceil((until - time) / 1000));
  }
  function record(key, limit) {
    const last = now();
    const recent = (buckets.get(key)?.recent || []).filter(t => t > last - windowMs);
    recent.push(last);
    buckets.set(key, { recent, last, until: recent.length >= limit ? last + windowMs : 0 });
  }
  return {
    wait,
    registration(ip) {
      const delay = wait('', ip);
      if (!delay) record('ip:' + ip, 20);
      return delay;
    },
    failed(email, ip) {
      record('account:' + email, 5);
      record('ip:' + ip, 20);
    },
    success(email) { buckets.delete('account:' + email); }
  };
}
module.exports = { createLimits };
