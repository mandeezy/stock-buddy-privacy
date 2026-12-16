/*
 * Stock Buddy: Private portfolio encryption, version 1.
 *
 * This is all the code that creates, wraps and uses the key for a member's private portfolio. The page loads it
 * with a Subresource Integrity hash, so the browser refuses to run it if even one byte differs from the published
 * version. Every version is published at https://github.com/mandeezy/stock-buddy-privacy with its SHA-384 hash.
 *
 * How it works:
 *   - A random 256-bit AES-GCM "data key" encrypts the portfolio ({ portfolios, activeId }) in the browser.
 *   - The data key is wrapped (encrypted) twice: once with a key derived (HKDF-SHA-256) from the member's passkey
 *     through the WebAuthn PRF extension, and once with a random recovery key shown to the member once.
 *   - The server only ever receives the encrypted portfolio and the two wrapped copies of the data key.
 *     The passkey's PRF output, the recovery key and the unwrapped data key never leave the browser.
 *   - Unwrapped data keys are non-extractable CryptoKeys: page code can use them but can't read their bytes.
 *
 * Exposes window.SBPrivacy (frozen). It makes no network requests.
 */
(function () {
  "use strict";
  const PASSKEY_INFO = "stockbuddy-passkey-v1", RECOVERY_INFO = "stockbuddy-recovery-v1";
  const te = new TextEncoder(), td = new TextDecoder(), subtle = crypto.subtle;

  const b64e = b => { const u = new Uint8Array(b); let s = ""; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const b64d = s => { s = String(s).replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; const r = atob(s), u = new Uint8Array(r.length); for (let i = 0; i < r.length; i++) u[i] = r.charCodeAt(i); return u; };
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));

  // Key-encryption key from passkey PRF output or recovery-key bytes.
  async function kek(bytes, info) {
    const base = await subtle.importKey("raw", bytes, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: te.encode(info) }, base, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  }
  async function wrap(dk, k) { const iv = rnd(12); return { iv: b64e(iv), ct: b64e(await subtle.wrapKey("raw", dk, k, { name: "AES-GCM", iv })) }; }
  const unwrap = (w, k) => subtle.unwrapKey("raw", b64d(w.ct), k, { name: "AES-GCM", iv: b64d(w.iv) }, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);

  // Recovery key: 20 random bytes shown as 32 base32 characters in groups of 4.
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  function recEncode(u) { let bits = 0, val = 0, out = ""; for (const b of u) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } return out.match(/.{1,4}/g).join("-"); }
  function recDecode(str) {
    const s = String(str || "").toUpperCase().replace(/[^A-Z2-7]/g, ""); if (s.length !== 32) return null;
    let bits = 0, val = 0; const out = [];
    for (const c of s) { val = (val << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
    return new Uint8Array(out);
  }

  async function encrypt(dk, data) { const iv = rnd(12); return { iv: b64e(iv), ct: b64e(await subtle.encrypt({ name: "AES-GCM", iv }, dk, te.encode(JSON.stringify(data)))) }; }
  async function decrypt(dk, enc) { return JSON.parse(td.decode(await subtle.decrypt({ name: "AES-GCM", iv: b64d(enc.iv) }, dk, b64d(enc.ct)))); }

  // Passkeys are used only as a key source (PRF), never to sign in, so no server challenge is involved.
  const supported = () => !!(window.PublicKeyCredential && navigator.credentials && subtle);

  // Create a passkey. Returns { id, salt, first } where first is the PRF output, or null if this browser
  // only gives it on a second tap (then call passkeyPrf), or { unsupported: true } if PRF isn't available.
  async function createPasskey(email) {
    const salt = rnd(32);
    const c = await navigator.credentials.create({ publicKey: {
      rp: { name: "Stock Buddy", id: location.hostname },
      user: { id: rnd(16), name: email, displayName: "Stock Buddy portfolio (" + email + ")" },
      challenge: rnd(32),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      timeout: 120000, extensions: { prf: { eval: { first: salt } } } } });
    const x = (c.getClientExtensionResults() || {}).prf || {};
    if (x.enabled === false) return { unsupported: true };
    return { id: b64e(c.rawId), salt: b64e(salt), first: (x.results && x.results.first) ? new Uint8Array(x.results.first) : null };
  }

  // Ask for one of the member's passkeys and return { id, first } (its PRF output for that passkey's salt).
  async function passkeyPrf(creds) {
    const byCred = {}; creds.forEach(c => { byCred[c.id] = { first: b64d(c.salt) }; });
    const a = await navigator.credentials.get({ publicKey: { challenge: rnd(32), rpId: location.hostname,
      allowCredentials: creds.map(c => ({ type: "public-key", id: b64d(c.id) })), userVerification: "required",
      timeout: 120000, extensions: { prf: { evalByCredential: byCred } } } });
    const r = (a.getClientExtensionResults() || {}).prf; if (!r || !r.results || !r.results.first) throw new Error("noprf");
    return { id: b64e(a.rawId), first: new Uint8Array(r.results.first) };
  }

  // Turn private mode on: new data key, wrapped by the passkey and by a new recovery key, and the data encrypted.
  // Returns { enc, dk, recoveryKey }. enc is what the server stores; dk is a non-extractable copy for this session.
  async function newVault(passkey, data) {
    const dkx = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const recRaw = rnd(20), recKek = await kek(recRaw, RECOVERY_INFO);
    const rec = { wrap: await wrap(dkx, recKek) };
    const cred = { id: passkey.id, salt: passkey.salt, wrap: await wrap(dkx, await kek(passkey.first, PASSKEY_INFO)) };
    const e = await encrypt(dkx, data);
    const dk = await unwrap(rec.wrap, recKek);
    return { enc: { v: 1, iv: e.iv, ct: e.ct, creds: [cred], rec }, dk, recoveryKey: recEncode(recRaw) };
  }

  // Unlock with a passkey (asks the member to verify). Returns the non-extractable data key.
  async function unlockWithPasskey(enc) {
    const r = await passkeyPrf(enc.creds), c = enc.creds.find(x => x.id === r.id) || enc.creds[0];
    return unwrap(c.wrap, await kek(r.first, PASSKEY_INFO));
  }
  // Unlock with a recovery key. Throws Error("format") if it isn't 32 base32 characters.
  async function unlockWithRecovery(enc, key) {
    const raw = recDecode(key); if (!raw) throw new Error("format");
    return unwrap(enc.rec.wrap, await kek(raw, RECOVERY_INFO));
  }

  window.SBPrivacy = Object.freeze({ version: 1, supported, createPasskey, passkeyPrf, newVault, unlockWithPasskey, unlockWithRecovery, encrypt, decrypt });
})();
