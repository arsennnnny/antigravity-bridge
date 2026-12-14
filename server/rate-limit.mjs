/**
 * Sliding-window rate limiter and progressive brute-force lockout.
 * Zero dependencies, bounded memory to resist DoS.
 */

const DEFAULT_MAX_KEYS = 2000;

export class RateLimiter {
  constructor(options = {}) {
    this.authWindowMs = options.authWindowMs ?? 15 * 60 * 1000;
    this.authMaxFailures = options.authMaxFailures ?? 5;
    this.globalMaxFailures = options.globalMaxFailures ?? 15;
    this.baseLockoutMs = options.baseLockoutMs ?? 15 * 60 * 1000;
    this.maxLockoutMs = options.maxLockoutMs ?? 60 * 60 * 1000;
    this.apiWindowMs = options.apiWindowMs ?? 60 * 1000;
    this.apiMaxRequests = options.apiMaxRequests ?? 120;
    this.maxKeys = options.maxKeys ?? DEFAULT_MAX_KEYS;
    this.now = options.now ?? (() => Date.now());

    this.authState = new Map();
    this.apiState = new Map();
    this.globalFailures = [];
    this.globalLockUntil = 0;
  }

  #pruneMap(map) {
    if (map.size < this.maxKeys) {
      return;
    }
    const oldestKey = map.keys().next().value;
    if (oldestKey !== undefined) {
      map.delete(oldestKey);
    }
  }

  #pruneTimestamps(list, cutoff) {
    let idx = 0;
    while (idx < list.length && list[idx] < cutoff) {
      idx += 1;
    }
    return idx > 0 ? list.slice(idx) : list;
  }

  checkAuthAllowed(ip) {
    const current = this.now();
    if (this.globalLockUntil > current) {
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil((this.globalLockUntil - current) / 1000),
      };
    }

    const record = this.authState.get(ip);
    if (record && record.lockUntil > current) {
      return {
        allowed: false,
        retryAfterSeconds: Math.ceil((record.lockUntil - current) / 1000),
      };
    }

    return { allowed: true, retryAfterSeconds: 0 };
  }

  recordAuthFailure(ip) {
    const current = this.now();
    const cutoff = current - this.authWindowMs;

    this.globalFailures = this.#pruneTimestamps(this.globalFailures, cutoff);
    this.globalFailures.push(current);
    if (this.globalFailures.length >= this.globalMaxFailures) {
      this.globalLockUntil = current + this.baseLockoutMs;
    }

    let record = this.authState.get(ip);
    if (!record) {
      this.#pruneMap(this.authState);
      record = { failures: [], lockoutCount: 0, lockUntil: 0 };
      this.authState.set(ip, record);
    }

    record.failures = this.#pruneTimestamps(record.failures, cutoff);
    record.failures.push(current);

    if (record.failures.length >= this.authMaxFailures) {
      record.lockoutCount += 1;
      const multiplier = 2 ** Math.min(record.lockoutCount - 1, 4);
      const duration = Math.min(this.baseLockoutMs * multiplier, this.maxLockoutMs);
      record.lockUntil = current + duration;
      record.failures = [];
    }
  }

  recordAuthSuccess(ip) {
    this.authState.delete(ip);
  }

  checkApiAllowed(key) {
    const current = this.now();
    const cutoff = current - this.apiWindowMs;

    let timestamps = this.apiState.get(key);
    if (!timestamps) {
      this.#pruneMap(this.apiState);
      timestamps = [];
    } else {
      timestamps = this.#pruneTimestamps(timestamps, cutoff);
    }

    if (timestamps.length >= this.apiMaxRequests) {
      this.apiState.set(key, timestamps);
      const retryMs = Math.max(1000, timestamps[0] + this.apiWindowMs - current);
      return { allowed: false, retryAfterSeconds: Math.ceil(retryMs / 1000) };
    }

    timestamps.push(current);
    this.apiState.set(key, timestamps);
    return { allowed: true, retryAfterSeconds: 0 };
  }
}
