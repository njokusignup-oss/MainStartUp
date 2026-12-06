/*
 * CredentialGuard — zero-knowledge password fingerprints.
 *
 * A fingerprint is { prefix, length } where
 *     prefix = first 16 bits (4 hex chars) of SHA-256(salt || 0x00 || password)
 *     salt   = 128-bit random value generated once per install, kept in
 *              chrome.storage.local and never transmitted.
 *
 * Privacy properties
 *   - 16 bits is deliberately lossy: ~1 in 65,536 of all strings share any given
 *     prefix, so a stolen fingerprint store cannot confirm a guess offline with
 *     useful confidence (k-anonymity), and the per-install salt defeats
 *     precomputed tables across users.
 *   - The length is kept to suppress false positives (a candidate is only hashed
 *     when its length equals a protected password's length). Length is weak
 *     information on its own and never leaves the device.
 *   - Neither the prefix nor the length is ever sent in telemetry.
 */
(function (root) {
  'use strict';

  const Sha = root.CGSha256 || (typeof require === 'function' ? require('./sha256.js') : null);

  const MIN_PASSWORD_LENGTH = 6;
  const MAX_PASSWORD_LENGTH = 256;
  const PREFIX_HEX_CHARS = 4; // 16 bits

  function computePrefix(salt, password) {
    return Sha.sha256Hex(String(salt) + '\u0000' + String(password)).slice(0, PREFIX_HEX_CHARS);
  }

  function isEligible(password) {
    return typeof password === 'string' &&
      password.length >= MIN_PASSWORD_LENGTH &&
      password.length <= MAX_PASSWORD_LENGTH &&
      !/^[•*●∙·•●]+$/.test(password); // JS-masked display value, not the real secret
  }

  /** @returns {{prefix:string,length:number}|null} */
  function createFingerprint(salt, password) {
    if (!salt || !isEligible(password)) return null;
    return { prefix: computePrefix(salt, password), length: password.length };
  }

  /**
   * Fast index so that the hot path (every keystroke) is a Set lookup and only
   * hashes when the candidate's length matches a protected password.
   */
  function buildIndex(fingerprints) {
    const byLength = new Map();
    for (const fp of fingerprints || []) {
      if (!fp || typeof fp.prefix !== 'string' || typeof fp.length !== 'number') continue;
      if (!byLength.has(fp.length)) byLength.set(fp.length, []);
      byLength.get(fp.length).push(fp);
    }
    return byLength;
  }

  /**
   * @param {Map<number, object[]>} index   from buildIndex()
   * @param {string} salt
   * @param {string} candidate               current/prospective field value
   * @param {(fp:object)=>boolean} [filter]  e.g. exclude fingerprints whose home domain is the current site
   * @returns {object|null} the matching fingerprint record
   */
  function findMatch(index, salt, candidate, filter) {
    if (!salt || !index || !isEligible(candidate)) return null;
    const bucket = index.get(candidate.length);
    if (!bucket || bucket.length === 0) return null;
    const prefix = computePrefix(salt, candidate);
    for (const fp of bucket) {
      if (fp.prefix === prefix && (!filter || filter(fp))) return fp;
    }
    return null;
  }

  /** 128-bit random salt as hex. */
  function generateSalt() {
    const bytes = new Uint8Array(16);
    root.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  const api = {
    MIN_PASSWORD_LENGTH, PREFIX_HEX_CHARS,
    computePrefix, createFingerprint, buildIndex, findMatch, generateSalt, isEligible
  };
  root.CGFingerprint = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
