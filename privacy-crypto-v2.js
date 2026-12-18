/*
 * Stock Buddy: Private portfolio encryption, version 2 (password).
 *
 * This is all the code that creates, wraps and uses the key for a member's private portfolio. The page loads it
 * with a Subresource Integrity hash, so the browser refuses to run it if even one byte differs from the published
 * version. Every version is published at https://github.com/mandeezy/stock-buddy-privacy with its SHA-384 hash.
 *
 * How it works:
 *   - A random 256-bit AES-GCM "data key" encrypts the portfolio ({ portfolios, activeId }) in the browser.
 *   - The data key is wrapped (encrypted) with a key derived from the member's portfolio password using
 *     PBKDF2-HMAC-SHA-256, 600,000 iterations and a random 16-byte salt.
 *   - The server only ever receives the encrypted portfolio, the wrapped data key, the salt and the iteration count.
 *     The password and the unwrapped data key never leave the browser.
 *   - Unwrapped data keys are non-extractable CryptoKeys: page code can use them but can't read their bytes.
 *
 * Exposes window.SBPrivacy (frozen). It makes no network requests.
 */
(function () {
  "use strict";
  const ITER = 600000, MIN_LEN = 12;
  const te = new TextEncoder(), td = new TextDecoder(), subtle = crypto.subtle;

  const b64e = b => { const u = new Uint8Array(b); let s = ""; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const b64d = s => { s = String(s).replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; const r = atob(s), u = new Uint8Array(r.length); for (let i = 0; i < r.length; i++) u[i] = r.charCodeAt(i); return u; };
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));

  // Key-encryption key from the password.
  async function kek(password, salt, iter) {
    const base = await subtle.importKey("raw", te.encode(String(password).normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, base, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  }
  async function wrap(dk, k) { const iv = rnd(12); return { iv: b64e(iv), ct: b64e(await subtle.wrapKey("raw", dk, k, { name: "AES-GCM", iv })) }; }
  const unwrap = (w, k, extractable) => subtle.unwrapKey("raw", b64d(w.ct), k, { name: "AES-GCM", iv: b64d(w.iv) }, { name: "AES-GCM", length: 256 }, !!extractable, ["encrypt", "decrypt"]);
  async function lock(dk, password) { const salt = rnd(16); return { kdf: { name: "PBKDF2-SHA256", iter: ITER, salt: b64e(salt) }, wrap: await wrap(dk, await kek(password, salt, ITER)) }; }
  const keyFor = (enc, password) => kek(password, b64d(enc.kdf.salt), enc.kdf.iter);

  async function encrypt(dk, data) { const iv = rnd(12); return { iv: b64e(iv), ct: b64e(await subtle.encrypt({ name: "AES-GCM", iv }, dk, te.encode(JSON.stringify(data)))) }; }
  async function decrypt(dk, enc) { return JSON.parse(td.decode(await subtle.decrypt({ name: "AES-GCM", iv: b64d(enc.iv) }, dk, b64d(enc.ct)))); }

  const supported = () => !!(window.crypto && subtle);
  const strongEnough = password => String(password || "").length >= MIN_LEN;

  // Turn private mode on. Returns { enc, dk }: enc is what the server stores, dk a non-extractable key for this session.
  async function newVault(password, data) {
    if (!strongEnough(password)) throw new Error("weak");
    const dkx = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const l = await lock(dkx, password), e = await encrypt(dkx, data);
    const enc = { v: 2, iv: e.iv, ct: e.ct, kdf: l.kdf, wrap: l.wrap };
    return { enc, dk: await unwrap(l.wrap, await keyFor(enc, password), false) };
  }
  // Unlock with the password. Returns the non-extractable data key; rejects if the password is wrong.
  async function unlock(enc, password) { return unwrap(enc.wrap, await keyFor(enc, password), false); }
  // Change the password. Returns the new { kdf, wrap } to store; the encrypted portfolio itself doesn't change.
  async function changePassword(enc, oldPassword, newPassword) {
    if (!strongEnough(newPassword)) throw new Error("weak");
    const dkx = await unwrap(enc.wrap, await keyFor(enc, oldPassword), true);   // in memory only, for re-wrapping
    return lock(dkx, newPassword);
  }

  window.SBPrivacy = Object.freeze({ version: 2, minLength: MIN_LEN, supported, strongEnough, newVault, unlock, changePassword, encrypt, decrypt });
})();
