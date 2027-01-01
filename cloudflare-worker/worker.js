// DEPRECATED LEGACY SAMPLE — DO NOT DEPLOY FOR NEW PRODUCTION USE.
// This Worker retains the old "amardns" KV key-storage design. It is not the
// encrypted ODOH_KEYS/schema-2 Worker maintained in abir614/ODoH-KEY-GEN.
// Keep this file only for historical compatibility; use that repository's
// worker/worker.js for current production deployments.

const RAW = "https://raw.githubusercontent.com/abir614/-";
const DATA = RAW + "/filter";
const UPSTREAMS = RAW + "/0/dns-upstream.json";
const FALLBACK = ["https://9.9.9.10/dns-query", "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];

let F = null;            // loaded filter
let upstreams = FALLBACK;
let checkedAt = 0, busySince = 0, lastError = null, ipError = null;

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function get(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(8000) });
  if (!r.ok) { await r.body?.cancel(); throw new Error("HTTP " + r.status + " " + url); }
  return r;
}

// ---------- filter (KV binding "amardns" keeps a copy for fast cold starts) ----------
const build = (meta, buf) => ({ ...meta, words: new Uint32Array(buf), allow: new Set(meta.allowExact), allowWild: new Set(meta.allowWild), block: new Set(meta.blockExact), ips: new Set(meta.ips), allowIps: new Set(meta.allowIps) });
const sig = m => JSON.stringify([m.file, m.builtAt, m.allowExact, m.allowWild, m.blockExact]);
const kvFilter = async (env, meta) => {
  try {
    const buf = await env.amardns?.get("f:" + meta.file, { type: "arrayBuffer", cacheTtl: 3600 });
    return buf && buf.byteLength === meta.bytes ? buf : null;
  } catch { return null; }
};

async function fromKV(env) {
  try {
    const meta = await env.amardns?.get("meta", "json");
    if (!meta) return false;
    const buf = await kvFilter(env, meta);
    if (buf) F = { ...build(meta, buf), sig: sig(meta) };
  } catch {}
  return !!F;
}

async function refresh(env) {
  busySince = Date.now();
  try {
    const meta = await (await get(DATA + "/meta.json?t=" + Date.now())).json();
    const next = sig(meta);
    if (!F || F.sig !== next) {
      let buf = F?.file === meta.file ? F.words.buffer : await kvFilter(env, meta);
      const fresh = !buf;
      if (fresh) buf = await (await get(DATA + "/" + meta.file)).arrayBuffer();
      if (buf.byteLength !== meta.bytes) throw new Error("filter size mismatch");
      F = { ...build(meta, buf), sig: next };
      ipError = meta.ips ? null : "meta.json has no IP list: run the Build DNS filter workflow";
      // a KV failure must not affect DNS
      if (env.amardns) {
        try {
          if (fresh) await env.amardns.put("f:" + meta.file, buf, { expirationTtl: 2592000 });
          const stored = await env.amardns.get("meta", "json");
          if (!stored || sig(stored) !== next) await env.amardns.put("meta", JSON.stringify(meta));
        } catch {}
      }
    }
    lastError = null;
  } catch (e) { lastError = e.message; }
  try {
    const j = await (await get(UPSTREAMS + "?t=" + Date.now())).json();
    const rank = { high: 0, medium: 1, low: 2 };
    const list = j.dns_over_https.filter(u => u.url.startsWith("https://"))
      .sort((a, b) => (rank[a.aura] ?? 1) - (rank[b.aura] ?? 1)).map(u => u.url);
    if (list.length) upstreams = list;
  } catch (e) { lastError ??= e.message; }
  checkedAt = Date.now();
  busySince = 0;
}

async function ready(env, ctx) {
  const busy = Date.now() - busySince < 20000;
  if (F) {
    // recheck every 15 min; the 8 MB file is downloaded only when it changes
    if (!busy && Date.now() - checkedAt > 9e5) ctx.waitUntil(refresh(env));
    return;
  }
  if (!busy && Date.now() - checkedAt > 30000) {
    busySince = Date.now();
    if (await fromKV(env)) { ctx.waitUntil(refresh(env)); return; }
    return refresh(env);
  }
  for (let i = 0; i < 100 && !F && busySince; i++) await sleep(50);
}

function inBloom(d) {
  let e = 2166136261, s = 16777619;
  for (let i = 0; i < d.length; i++) {
    const c = d.charCodeAt(i) | 32;
    e = Math.imul(e ^ c, 16777619);
    s = Math.imul(s ^ c, 1540483477);
    s = (s << 13) | (s >>> 19);
  }
  e ^= e >>> 16; e = Math.imul(e, 2246822507); e ^= e >>> 13; e = Math.imul(e, 3266489909); e ^= e >>> 16;
  s ^= s >>> 16; s = Math.imul(s, 2246822507); s ^= s >>> 13; s = Math.imul(s, 3266489909); s ^= s >>> 16;
  s = (s | 1) >>> 0; e >>>= 0;
  const mask = F.bytes * 8 - 1;
  for (let n = 0; n < F.hashes; n++) {
    const bit = (e + Math.imul(n, s)) & mask;
    if (!(F.words[bit >>> 5] & (1 << (bit & 31)))) return false;
  }
  return true;
}

function suffixes(d) {
  const p = d.split("."), out = [];
  for (let i = 0; i < p.length - 1; i++) out.push(p.slice(i).join("."));
  return out;
}

// optional Worker variables: ALLOW="a.com,b.com"  BLOCK="c.com"
const csv = v => new Set((v || "").toLowerCase().split(",").map(x => x.trim()).filter(Boolean));
let myAllow = new Set(), myBlock = new Set();
export function setRules(env) { myAllow = csv(env.ALLOW); myBlock = csv(env.BLOCK); }
const userAllowed = d => suffixes(d).some(x => myAllow.has(x));

export function isBlocked(domain) {
  if (!domain.includes(".")) return false;
  if (userAllowed(domain)) return false;
  const list = suffixes(domain);
  if (list.some(d => myBlock.has(d))) return true;
  if (!F) return false;
  if (F.allow.has(domain)) return false;
  if (F.block.has(domain)) return true;
  // most specific match wins: evil.pages.dev beats a whitelisted *.pages.dev
  for (const d of list) {
    if (F.allowWild.has(d)) return false;
    if (inBloom(d)) return true;
  }
  return false;
}

// ---------- answer inspection ----------
function privateV4(a, b, c) {
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && (b & 192) === 64) ||
    (a === 169 && b === 254) || (a === 172 && (b & 240) === 16) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b & 254) === 18) ||
    (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
}

function privateV6(x) {
  const zero = (i, j) => x.subarray(i, j).every(v => v === 0);
  const v4 = i => privateV4(x[i], x[i + 1], x[i + 2]);
  if (zero(0, 10) && x[10] === 255 && x[11] === 255) return v4(12);          // v4-mapped
  if (zero(0, 12)) return true;                                              // ::, ::1, v4-compatible
  if (x[0] === 0 && x[1] === 0x64 && x[2] === 0xff && x[3] === 0x9b)         // NAT64
    return zero(4, 12) ? v4(12) : true;
  if (x[0] === 0x20 && x[1] === 0x02) return v4(2);                          // 6to4
  if (x[0] === 0x20 && x[1] === 0x01 && x[2] === 0x0d && x[3] === 0xb8) return true;
  return (x[0] & 254) === 0xfc || x[0] === 0xff || (x[0] === 0xfe && (x[1] & 128) === 128);
}

// reads a possibly compressed name, returns [name, offset after it]
function readName(m, i) {
  const labels = [];
  let end = 0, jumps = 0;
  for (;;) {
    if (i >= m.length) throw new Error("bad name");
    const n = m[i];
    if (n === 0) { i++; break; }
    if ((n & 192) === 192) {
      if (++jumps > 20) throw new Error("pointer loop");
      end ||= i + 2;
      i = ((n & 63) << 8) | m[i + 1];
      continue;
    }
    if (n > 63 || i + 1 + n > m.length) throw new Error("bad label");
    labels.push(String.fromCharCode(...m.subarray(i + 1, i + 1 + n)));
    i += n + 1;
  }
  return [labels.join(".").toLowerCase(), end || i];
}

function records(m) {
  const u16 = i => (m[i] << 8) | m[i + 1];
  let i = 12;
  for (let n = u16(4); n > 0; n--) i = readName(m, i)[1] + 4;
  const out = [];
  for (let n = u16(6) + u16(8) + u16(10); n > 0; n--) {
    i = readName(m, i)[1];
    if (i + 10 > m.length) throw new Error("short record");
    const type = u16(i), start = i + 10, end = start + u16(i + 8);
    if (end > m.length) throw new Error("short data");
    out.push({ type, start, end, pos: i - 1 });
    i = end;
  }
  return out;
}

// returns why an answer is unsafe, or null
export function threat(m, qname) {
  if (userAllowed(qname)) return null;
  const trusted = F?.allow.has(qname);
  const badName = d => d && !trusted && isBlocked(d);
  const u16 = i => (m[i] << 8) | m[i + 1];
  const listed = k => !trusted && F?.ips.has(k) && !F.allowIps.has(k);
  const ip4 = i => listed(m[i] + "." + m[i + 1] + "." + m[i + 2] + "." + m[i + 3]);
  const ip6 = i => listed(Array.from(m.subarray(i, i + 16), v => v.toString(16).padStart(2, "0")).join(""));
  for (const { type, start, end } of records(m)) {
    if (type === 1 && end - start === 4 && ip4(start)) return "blocked";
    if (type === 28 && end - start === 16 && ip6(start)) return "blocked";
    if (type === 1 && end - start === 4 && privateV4(m[start], m[start + 1], m[start + 2])) return "rebinding";
    if (type === 28 && end - start === 16 && privateV6(m.subarray(start, end))) return "rebinding";
    if ((type === 5 || type === 39) && badName(readName(m, start)[0])) return "cloaking";
    if (type === 64 || type === 65) { // SVCB / HTTPS
      let [target, i] = readName(m, start + 2);
      if (badName(target)) return "cloaking";
      for (; i + 4 <= end; i += 4 + u16(i + 2)) {
        const key = u16(i), stop = i + 4 + u16(i + 2);
        if (key === 4) for (let j = i + 4; j + 4 <= stop; j += 4)
          {
          if (privateV4(m[j], m[j + 1], m[j + 2])) return "rebinding";
          if (ip4(j)) return "blocked";
        }
        if (key === 6) for (let j = i + 4; j + 16 <= stop; j += 16)
          {
          if (privateV6(m.subarray(j, j + 16))) return "rebinding";
          if (ip6(j)) return "blocked";
        }
      }
    }
  }
  return null;
}

// remove per-client EDNS options: client subnet (privacy), cookie and padding (they differ
// between queries, which would stop the answer cache from ever matching)
export function stripECS(q) {
  const opt = records(q).find(r => r.type === 41);
  if (!opt) return q;
  const keep = [];
  for (let i = opt.start; i + 4 <= opt.end;) {
    const stop = i + 4 + ((q[i + 2] << 8) | q[i + 3]);
    if (((q[i] << 8) | q[i + 1]) !== 8 && ((q[i] << 8) | q[i + 1]) !== 10 && ((q[i] << 8) | q[i + 1]) !== 12) keep.push(...q.subarray(i, stop));
    i = stop;
  }
  const out = new Uint8Array([...q.subarray(0, opt.start), ...keep, ...q.subarray(opt.end)]);
  out[opt.start - 2] = keep.length >> 8;
  out[opt.start - 1] = keep.length & 255;
  return out;
}

// names that belong to a local network and should never go to a public resolver
const LOCAL = /(^|\.)(localhost|local|lan|internal|home\.arpa|(10|127|168\.192|254\.169|(1[6-9]|2\d|3[01])\.172)\.in-addr\.arpa)$/;

// if the client sent an EDNS OPT record, our own replies must carry one too (RFC 6891)
function withOpt(q, out) {
  let opt;
  try { opt = records(q).find(r => r.type === 41); } catch {}
  if (!opt) return out;
  const res = new Uint8Array(out.length + 11);
  res.set(out);
  res.set([0, 0, 41, 0x04, 0xd0, 0, 0, q[opt.start - 4] & 0x80, 0, 0, 0], out.length); // 1232 bytes, client's DO bit
  res[11] = 1;
  return res;
}

function reply(q, { end }, rcode) {
  const out = q.slice(0, end);
  out.set([0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0, 0], 2);
  return withOpt(q, out);
}

// best effort, per instance: 1000 queries per 10 seconds per IP
let hits = new Map(), windowStart = 0;
function limited(ip) {
  const now = Date.now();
  if (now - windowStart > 10000) { hits.clear(); windowStart = now; }
  const n = (hits.get(ip) || 0) + 1;
  hits.set(ip, n);
  return n > 1000;
}

function parse(q) {
  let i = 12;
  const labels = [];
  while (i < q.length && q[i]) {
    if (q[i] > 63) return null;
    labels.push(String.fromCharCode(...q.subarray(i + 1, i + 1 + q[i])));
    i += q[i] + 1;
  }
  if (i + 5 > q.length) return null;
  return { name: labels.join(".").toLowerCase(), type: (q[i + 1] << 8) | q[i + 2], end: i + 5 };
}

// A -> 0.0.0.0, AAAA -> ::, anything else -> empty answer
function blockedReply(q, { type, end }) {
  const len = type === 1 ? 4 : type === 28 ? 16 : 0;
  const out = new Uint8Array(end + (len ? 12 + len : 0));
  out.set(q.subarray(0, end));
  out.set([0x81, 0x80, 0, 1, 0, len ? 1 : 0, 0, 0, 0, 0], 2);
  if (len) out.set([0xc0, 0x0c, 0, type, 0, 1, 0, 0, 1, 0x2c, 0, len], end);
  return withOpt(q, out);
}

function matches(q, a) {
  if (a.length < 12 || a[0] !== q[0] || a[1] !== q[1] || !(a[2] & 128)) return false;
  try {
    const [name, i] = readName(q, 12), [other, j] = readName(a, 12);
    return name === other && q[i] === a[j] && q[i + 1] === a[j + 1];
  } catch { return false; }
}

async function forward(q) {
  // three from your list, then built-in fallbacks in case the list is bad
  for (const url of new Set([...upstreams.slice(0, 3), ...FALLBACK.slice(0, 2)])) {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
        body: q,
        signal: AbortSignal.timeout(1500),
      });
      if (r.ok) {
        const a = new Uint8Array(await r.arrayBuffer());
        if (matches(q, a)) {
          const rcode = a[3] & 15;
          if (rcode !== 2 && rcode !== 5) return a;
          continue; // this name failed here: try another, keep the order
        }
      } else await r.body?.cancel(); // release the connection
    } catch {}
    // move a failing resolver to the back
    upstreams = [...upstreams.filter(u => u !== url), url];
  }
  const fail = q.slice();
  fail[2] = 0x81; fail[3] = 0x82; // SERVFAIL
  return fail;
}

// ---------- answer cache (memory only, per instance) ----------
const cache = new Map();
let cacheHits = 0;
const cacheKey = q => String.fromCharCode(...q.subarray(2)); // everything except the query ID
const ttlAt = (m, i) => ((m[i] << 24) | (m[i + 1] << 16) | (m[i + 2] << 8) | m[i + 3]) >>> 0;

function cachePut(key, a) {
  const rcode = a[3] & 15;
  if (a.length > 1232 || (a[2] & 2) || (rcode !== 0 && rcode !== 3)) return;
  let ttls;
  try { ttls = records(a).filter(r => r.type !== 41).map(r => ttlAt(a, r.start - 6)); } catch { return; }
  const negative = rcode === 3 || !(a[6] || a[7]);
  const ttl = Math.min(...ttls, negative ? 60 : 300);
  if (!ttls.length || ttl < 1) return;
  if (cache.size >= 1000) cache.delete(cache.keys().next().value);
  cache.set(key, { a: a.slice(), at: Date.now(), ttl });
}

// returns a copy with this query's ID and the TTLs lowered by the time spent cached
function cacheGet(key, q) {
  const hit = cache.get(key);
  if (!hit) return null;
  const age = Math.floor((Date.now() - hit.at) / 1000);
  if (age >= hit.ttl) { cache.delete(key); return null; }
  const a = hit.a.slice();
  a[0] = q[0]; a[1] = q[1];
  for (const r of records(a)) {
    if (r.type === 41) continue;
    const i = r.start - 6, t = Math.max(0, ttlAt(a, i) - age);
    a.set([t >>> 24, (t >>> 16) & 255, (t >>> 8) & 255, t & 255], i);
  }
  cacheHits++;
  return a;
}

const SECURITY = { "x-content-type-options": "nosniff", "strict-transport-security": "max-age=63072000", "referrer-policy": "no-referrer" };
const dns = (body, cache) => new Response(body, { headers: { ...SECURITY, ...(cache && { "x-cache": cache }), "content-type": "application/dns-message", "cache-control": "no-store", "access-control-allow-origin": "*" } });
const odohMsg = (body, status = 200) => new Response(body, { status, headers: { ...SECURITY, "content-type": "application/oblivious-dns-message", "cache-control": "no-store" } });

// ---------- ODoH target (RFC 9230 / HPKE Base mode: X25519 + HKDF-SHA256 + AES-128-GCM) ----------
const ODOH_VERSION = 0x0001;
const ODOH_KEM_ID = 0x0020;  // DHKEM(X25519, HKDF-SHA256)
const ODOH_KDF_ID = 0x0001;  // HKDF-SHA256
const ODOH_AEAD_ID = 0x0001; // AES-128-GCM
const ODOH_NK = 16, ODOH_NN = 12, ODOH_NH = 32;
const ODOH_CT_MSG = "application/oblivious-dns-message";
const ODOH_CT_CFG = "application/oblivious-dns-configs";
const X25519_PKCS8_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const TE = new TextEncoder();
const HPKE_V1 = TE.encode("HPKE-v1");
const SUITE_KEM = new Uint8Array([0x4b, 0x45, 0x4d, 0x00, 0x20]); // "KEM" || 0x0020
const SUITE_HPKE = new Uint8Array([0x48, 0x50, 0x4b, 0x45, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01]); // "HPKE" || kem || kdf || aead
const INFO_QUERY = TE.encode("odoh query");
const INFO_KEY_ID = TE.encode("odoh key id");
const INFO_RESP = TE.encode("odoh response");
const INFO_RESP_KEY = TE.encode("odoh key");
const INFO_RESP_NONCE = TE.encode("odoh nonce");

const concatBytes = (...parts) => {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
};
const u16be = n => new Uint8Array([(n >>> 8) & 255, n & 255]);
const readU16 = (b, i) => (b[i] << 8) | b[i + 1];
const hexToBytes = h => {
  const s = h.trim();
  if (!/^[0-9a-fA-F]+$/.test(s) || s.length % 2) throw new Error("invalid hex key");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const bytesToHex = b => Array.from(b, v => v.toString(16).padStart(2, "0")).join("");
const bytesEq = (a, b) => {
  let diff = a.length ^ b.length;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) diff |= a[i] ^ b[i];
  return diff === 0;
};

async function hmacSha256(keyBytes, data) {
  const key = await crypto.subtle.importKey("raw", keyBytes.length ? keyBytes : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}
const hkdfExtract = (salt, ikm) => hmacSha256(salt, ikm);
async function hkdfExpand(prk, info, len) {
  if (len > 32) throw new Error("hkdfExpand len > 32 not needed");
  return (await hmacSha256(prk, concatBytes(info, new Uint8Array([1])))).slice(0, len);
}
const labeledExtract = (salt, label, ikm, suiteId) => hkdfExtract(salt, concatBytes(HPKE_V1, suiteId, TE.encode(label), ikm));
const labeledExpand = (prk, label, info, len, suiteId) => hkdfExpand(prk, concatBytes(u16be(len), HPKE_V1, suiteId, TE.encode(label), info), len);

let odohState = null; // { sk, pkRaw, keyId, configsBytes }
let odohPromise = null;

async function buildOdohState(sk, pkRaw) {
  // ObliviousDoHConfigContents: kem_id(2) || kdf_id(2) || aead_id(2) || len(pk)(2) || pk(32)
  const contents = concatBytes(u16be(ODOH_KEM_ID), u16be(ODOH_KDF_ID), u16be(ODOH_AEAD_ID), u16be(pkRaw.length), pkRaw);
  const prk = await hkdfExtract(new Uint8Array(0), contents);
  const keyId = await hkdfExpand(prk, INFO_KEY_ID, ODOH_NH);
  // ObliviousDoHConfig: version(2) || len(contents)(2) || contents
  const cfg = concatBytes(u16be(ODOH_VERSION), u16be(contents.length), contents);
  // ObliviousDoHConfigs: len(configs)(2) || cfg
  const configsBytes = concatBytes(u16be(cfg.length), cfg);
  return { sk, pkRaw, keyId, configsBytes };
}

async function getOdohState(env) {
  if (odohState) return odohState;
  odohPromise ??= (async () => {
    // 1) Explicit secrets (recommended for multi-colo consistency without KV)
    if (env.ODOH_PRIVATE_KEY && env.ODOH_PUBLIC_KEY) {
      const skRaw = hexToBytes(env.ODOH_PRIVATE_KEY);
      const pkRaw = hexToBytes(env.ODOH_PUBLIC_KEY);
      if (skRaw.length !== 32 || pkRaw.length !== 32) throw new Error("ODOH keys must be 32-byte hex");
      const sk = await crypto.subtle.importKey("pkcs8", concatBytes(X25519_PKCS8_PREFIX, skRaw), { name: "X25519" }, false, ["deriveBits"]);
      odohState = await buildOdohState(sk, pkRaw);
      return odohState;
    }
    // 2) KV-persisted keypair (reuses existing optional "amardns" KV binding)
    if (env.amardns) {
      try {
        const saved = await env.amardns.get("odoh:keypair", "json");
        if (saved?.sk && saved?.pk) {
          const sk = await crypto.subtle.importKey("pkcs8", hexToBytes(saved.sk), { name: "X25519" }, false, ["deriveBits"]);
          odohState = await buildOdohState(sk, hexToBytes(saved.pk));
          return odohState;
        }
      } catch {}
    }
    // 3) Auto-generate X25519 keypair (and save to KV if bound)
    const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const pkRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    if (env.amardns) {
      try {
        const skPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
        await env.amardns.put("odoh:keypair", JSON.stringify({ sk: bytesToHex(skPkcs8), pk: bytesToHex(pkRaw) }));
      } catch {}
    }
    odohState = await buildOdohState(kp.privateKey, pkRaw);
    return odohState;
  })().catch(e => { odohPromise = null; throw e; });
  return odohPromise;
}

function parseOdohMessage(bytes) {
  if (bytes.length < 5) throw new Error("short odoh message");
  const msgType = bytes[0];
  const keyIdLen = readU16(bytes, 1);
  let off = 3;
  if (off + keyIdLen + 2 > bytes.length) throw new Error("truncated key_id");
  const keyId = bytes.subarray(off, off + keyIdLen);
  off += keyIdLen;
  const encLen = readU16(bytes, off);
  off += 2;
  if (off + encLen !== bytes.length || encLen === 0) throw new Error("invalid encrypted_message length");
  const encrypted = bytes.subarray(off, off + encLen);
  return { msgType, keyId, encrypted };
}

function parsePlaintext(qPlain) {
  if (qPlain.length < 4) throw new Error("short odoh plaintext");
  const dnsLen = readU16(qPlain, 0);
  if (2 + dnsLen + 2 > qPlain.length) throw new Error("truncated dns_message");
  const dnsMsg = qPlain.subarray(2, 2 + dnsLen);
  const padLen = readU16(qPlain, 2 + dnsLen);
  if (2 + dnsLen + 2 + padLen !== qPlain.length) throw new Error("invalid padding length");
  return dnsMsg;
}

function encodePlaintext(dnsMsg, block = 128) {
  // ObliviousDoHMessagePlaintext: len(dns)(2) || dns || len(padding)(2) || padding
  // Block-aligned padding hides blocked vs allowed response size differences from relays.
  const total = 4 + dnsMsg.length;
  const rem = block > 0 ? total % block : 0;
  const padLen = rem === 0 ? 0 : block - rem;
  return concatBytes(u16be(dnsMsg.length), dnsMsg, u16be(padLen), new Uint8Array(padLen));
}

async function handleOdohQuery(rawBody, env, ctx) {
  if (rawBody.length > 8192) return odohMsg("ODoH message too large", 413);
  let state;
  try { state = await getOdohState(env); }
  catch { return odohMsg("ODoH key unavailable", 500); }

  let msg;
  try { msg = parseOdohMessage(rawBody); }
  catch { return odohMsg("Bad ODoH message", 400); }

  if (msg.msgType !== 0x01) return odohMsg("Expected ODoH query", 400);
  if (!bytesEq(msg.keyId, state.keyId)) return odohMsg("Unknown key_id", 401);
  if (msg.encrypted.length < 32 + 16) return odohMsg("Short encrypted query", 400);

  let qPlain, exporterSecret;
  try {
    const enc = msg.encrypted.subarray(0, 32);
    const ct = msg.encrypted.subarray(32);

    // DHKEM(X25519, HKDF-SHA256) Decap
    const pkE = await crypto.subtle.importKey("raw", enc, { name: "X25519" }, false, []);
    const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pkE }, state.sk, 256));
    const kemContext = concatBytes(enc, state.pkRaw);
    const eaePrk = await labeledExtract(new Uint8Array(0), "eae_prk", dh, SUITE_KEM);
    const sharedSecret = await labeledExpand(eaePrk, "shared_secret", kemContext, 32, SUITE_KEM);

    // HPKE KeyScheduleR (mode_base = 0x00)
    const pskIdHash = await labeledExtract(new Uint8Array(0), "psk_id_hash", new Uint8Array(0), SUITE_HPKE);
    const infoHash = await labeledExtract(new Uint8Array(0), "info_hash", INFO_QUERY, SUITE_HPKE);
    const ksContext = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
    const secret = await labeledExtract(sharedSecret, "secret", new Uint8Array(0), SUITE_HPKE);
    const key = await labeledExpand(secret, "key", ksContext, ODOH_NK, SUITE_HPKE);
    const baseNonce = await labeledExpand(secret, "base_nonce", ksContext, ODOH_NN, SUITE_HPKE);
    exporterSecret = await labeledExpand(secret, "exp", ksContext, 32, SUITE_HPKE);

    // Open(aad, ct) with seq = 0 -> nonce = base_nonce
    const aad = concatBytes(new Uint8Array([0x01]), u16be(msg.keyId.length), msg.keyId);
    const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
    qPlain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: baseNonce, additionalData: aad }, aesKey, ct));
  } catch {
    return odohMsg("ODoH decryption failed", 401);
  }

  let dnsQuery;
  try { dnsQuery = parsePlaintext(qPlain); }
  catch { return odohMsg("Bad ODoH plaintext", 400); }

  const res = await resolveDnsQuery(dnsQuery, env, ctx);
  if (res.status) return odohMsg("Bad DNS query", res.status);

  // Encrypt response per RFC 9230 Section 6.3
  const rPlain = encodePlaintext(res.body);
  const respNonce = crypto.getRandomValues(new Uint8Array(ODOH_NK)); // max(Nn, Nk) = 16
  const odohSecret = await labeledExpand(exporterSecret, "sec", INFO_RESP, ODOH_NK, SUITE_HPKE);
  const salt = concatBytes(qPlain, u16be(respNonce.length), respNonce);
  const odohPrk = await hkdfExtract(salt, odohSecret);
  const respKey = await hkdfExpand(odohPrk, INFO_RESP_KEY, ODOH_NK);
  const respIv = await hkdfExpand(odohPrk, INFO_RESP_NONCE, ODOH_NN);
  const respAad = concatBytes(new Uint8Array([0x02]), u16be(respNonce.length), respNonce);
  const respAesKey = await crypto.subtle.importKey("raw", respKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const respCt = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: respIv, additionalData: respAad }, respAesKey, rPlain));

  const out = concatBytes(new Uint8Array([0x02]), u16be(respNonce.length), respNonce, u16be(respCt.length), respCt);
  return odohMsg(out, 200);
}

async function resolveDnsQuery(q, env, ctx) {
  // a standard query with exactly one question
  const question = q.length >= 17 && q.length <= 4096 && !(q[2] & 0xf8) && q[4] === 0 && q[5] === 1 ? parse(q) : null;
  if (!question) return { status: 400 };
  const { name, type } = question;
  if (type === 251 || type === 252 || type === 255) return { body: reply(q, question, 5) }; // REFUSED
  if (LOCAL.test(name) && !userAllowed(name)) return { body: reply(q, question, 3) };      // NXDOMAIN

  await ready(env, ctx);
  // fail closed: never answer unfiltered (set FAIL_OPEN=1 to change)
  if (!F && env.FAIL_OPEN !== "1") return { body: reply(q, question, 2) };
  if (isBlocked(name)) { record(env, ctx, name, "blocked"); return { body: blockedReply(q, question) }; }

  try {
    const clean = stripECS(q), key = cacheKey(clean);
    const cached = cacheGet(key, q);
    const answer = cached ?? await forward(clean);
    const bad = threat(answer, name); // cached answers are re-checked against the latest lists
    if (!bad && !cached) cachePut(key, answer);
    record(env, ctx, name, bad || "allowed", cached && !bad);
    return { body: bad ? blockedReply(q, question) : answer, cache: cached ? "HIT" : "MISS" };
  } catch {
    return { body: reply(q, question, 2) }; // malformed packet
  }
}

// ---------- stats (D1 binding "DNS") ----------
// Queries are buffered and written at most once per 20 s per instance (2 rows per write).
const zero = () => ({ allowed: 0, blocked: 0, rebinding: 0, cloaking: 0 });
let hitsPending = 0; // cache hits not yet written
let logs = [], counts = zero(), scheduledAt = 0, schema = null, dbError = null, readError = null;
const today = () => new Date().toISOString().slice(0, 10);

function init(db) {
  schema ??= db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS daily (day TEXT PRIMARY KEY, allowed INTEGER, blocked INTEGER, rebinding INTEGER, cloaking INTEGER)"),
    db.prepare("CREATE TABLE IF NOT EXISTS recent (slot INTEGER PRIMARY KEY, at INTEGER, entries TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS daily_hits (day TEXT PRIMARY KEY, hits INTEGER)"),
  ]).catch(e => { schema = null; throw e; });
  return schema;
}

async function flush(db) {
  await sleep(20000);
  const batch = logs, c = counts, h = hitsPending;
  hitsPending = 0;
  logs = []; counts = zero(); scheduledAt = 0;
  try {
    await init(db);
    await db.batch([
      db.prepare("INSERT INTO daily VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(day) DO UPDATE SET allowed = allowed + ?2, blocked = blocked + ?3, rebinding = rebinding + ?4, cloaking = cloaking + ?5")
        .bind(today(), c.allowed, c.blocked, c.rebinding, c.cloaking),
      // ring of 20 rows: fill empty slots, then overwrite the oldest
      db.prepare("INSERT OR REPLACE INTO recent VALUES ((SELECT CASE WHEN COUNT(*) < 20 THEN COUNT(*) ELSE (SELECT slot FROM recent ORDER BY at LIMIT 1) END FROM recent), ?1, ?2)")
        .bind(Date.now(), JSON.stringify(batch)),
      ...(h ? [db.prepare("INSERT INTO daily_hits VALUES (?1, ?2) ON CONFLICT(day) DO UPDATE SET hits = hits + ?2").bind(today(), h)] : []),
    ]);
    dbError = null;
  } catch (e) { dbError = e.message; }
}

function record(env, ctx, name, result, hit) {
  counts[result]++;
  if (hit) hitsPending++;
  logs.unshift({ time: Date.now(), name, result });
  if (logs.length > 100) logs.pop();
  if (env.DNS && Date.now() - scheduledAt > 35000) { scheduledAt = Date.now(); ctx.waitUntil(flush(env.DNS)); }
}

// stored totals for today (UTC) plus whatever this instance has not written yet
async function stats(env) {
  const total = { ...counts };
  let list = [...logs], hits = hitsPending;
  if (env.DNS) {
    try {
      await init(env.DNS);
      const [day, recent, stored] = await env.DNS.batch([
        env.DNS.prepare("SELECT * FROM daily WHERE day = ?1").bind(today()),
        env.DNS.prepare("SELECT entries FROM recent ORDER BY at DESC"),
        env.DNS.prepare("SELECT hits FROM daily_hits WHERE day = ?1").bind(today()),
      ]);
      for (const k in total) total[k] += day.results[0]?.[k] ?? 0;
      list = list.concat(recent.results.flatMap(r => JSON.parse(r.entries)));
      hits += stored.results[0]?.hits ?? 0;
      readError = null;
    } catch (e) { readError = e.message; }
  }
  return { counts: total, hitsToday: hits, logs: list.sort((a, b) => b.time - a.time).slice(0, 100) };
}

const PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AmarDNS Console</title>
<style>
:root{color-scheme:dark;--bg:#080b12;--card:#111724;--line:#222b3d;--mut:#8b98ad;--blue:#4f8cff;--green:#2dd4a0;--red:#fb6a6a;--amber:#f7b955}
*{box-sizing:border-box;margin:0}[hidden]{display:none!important}
body{background:radial-gradient(900px 500px at 10% -10%,#16244a,transparent),var(--bg);min-height:100vh;color:#eef2f8;font:14px/1.5 system-ui,sans-serif;padding:20px}
main{max-width:1040px;margin:auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px}
input,select,button{font:inherit;color:inherit;background:#0b101b;border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:0}
input:focus,select:focus{outline:2px solid var(--blue)}
button{background:var(--blue);border-color:var(--blue);color:#fff;font-weight:600;cursor:pointer}
small,th{color:var(--mut);font-weight:500}
#login{max-width:360px;margin:18vh auto;display:grid;gap:12px;text-align:center;padding:30px}
header,.row{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:14px}
h1{font-size:20px}h2{font-size:15px}
.pill{display:inline-block;padding:3px 10px;border-radius:99px;font-size:12px;font-weight:600;background:#1c2435}
.ok,.allowed{color:var(--green);background:#0f2b27}.bad,.blocked{color:var(--red);background:#33181f}.rebinding,.cloaking{color:var(--amber);background:#33270f}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:12px}
.stats b{display:block;font-size:24px;letter-spacing:-.5px}
section{margin-bottom:12px}
#test{display:flex;gap:8px}#test input{flex:1}
.scroll{max-height:420px;overflow:auto}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line)}
th{position:sticky;top:0;background:var(--card)}td:nth-child(2){font-family:ui-monospace,monospace;word-break:break-all}
</style></head><body><main>
<form class="card" id="login"><h1>AmarDNS</h1><small>Enter your dashboard key</small><input type="password" id="key" placeholder="Dashboard key" required autofocus><button>Unlock</button><small id="msg"></small></form>
<div id="app" hidden>
<header><h1>AmarDNS Console</h1><span class="pill" id="state"></span></header>
<div class="stats" id="stats"></div>
<div class="stats" id="counts"></div>
<section class="card"><div class="row"><h2>Test a domain</h2><span class="pill" id="out" hidden></span></div>
<form id="test"><input id="name" placeholder="example.com" required><button>Check</button></form></section>
<section class="card"><div class="row"><h2>Recent queries</h2><select id="filter"><option value="">All results</option><option>allowed</option><option>blocked</option><option>rebinding</option><option>cloaking</option></select></div>
<div class="scroll"><table><thead><tr><th>Time</th><th>Domain</th><th>Result</th></tr></thead><tbody id="logs"></tbody></table></div></section>
<small id="foot"></small>
</div></main><script>
const $ = id => document.getElementById(id);
let key = "", data, timer;
const el = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text ?? ""; if (cls) e.className = cls; return e; };
const api = async path => {
  const r = await fetch(path, { headers: { "x-api-key": key } });
  if (!r.ok) throw new Error(r.status === 401 ? "Wrong key, or DASHBOARD_KEY is not set" : "Error " + r.status);
  return r.json();
};
const cards = (id, items) => $(id).replaceChildren(...items.map(([k, v]) => { const c = el("div", "", "card"); c.append(el("small", k), el("b", Number(v).toLocaleString())); return c; }));
function rows() {
  const list = data.logs.filter(l => !$("filter").value || l.result === $("filter").value);
  $("logs").replaceChildren(...list.map(l => { const tr = el("tr"), td = el("td"); td.append(el("span", l.result, "pill " + l.result)); tr.append(el("td", new Date(l.time).toLocaleTimeString()), el("td", l.name), td); return tr; }));
  if (!list.length) { const td = el("td", "No queries yet"); td.colSpan = 3; const tr = el("tr"); tr.append(td); $("logs").append(tr); }
}
async function load() {
  data = await api("/api/status");
  const c = data.counts, err = data.lastError || data.ipError || data.dbError, good = data.status === "synced" && !err;
  $("state").textContent = good ? "Filter loaded" : err || data.status;
  $("state").className = "pill " + (good ? "ok" : "bad");
  cards("stats", [["Domains on blocklist", data.blocked], ["Whitelisted", data.whitelisted], ["Blocked IPs", data.ips], ["Upstream resolvers listed", data.upstreams]]);
  cards("counts", [["Allowed today", c.allowed], ["Blocked today", c.blocked], ["Rebinding stopped", c.rebinding], ["Cloaking stopped", c.cloaking], ["Cache hits today", data.hitsToday]]);
  $("foot").textContent = "Filter built " + (data.builtAt ? new Date(data.builtAt).toLocaleString() : "never") + " · " + (data.file || "no filter") + " · Last check " + (data.syncedAt ? new Date(data.syncedAt).toLocaleString() : "pending") + (data.stored ? " · Counts reset at 00:00 UTC and lag by about 20 s" : " · Stored history unavailable: showing this instance only");
  rows();
}
$("filter").onchange = rows;
$("login").onsubmit = async e => {
  e.preventDefault();
  key = $("key").value;
  try { await load(); $("app").hidden = false; $("login").hidden = true; clearInterval(timer); timer = setInterval(() => { if (!document.hidden) load().catch(() => {}); }, 15000); }
  catch (err) { $("msg").textContent = err.message; }
};
$("test").onsubmit = async e => {
  e.preventDefault();
  const out = $("out");
  out.hidden = false;
  try { const d = await api("/api/test?name=" + encodeURIComponent($("name").value.trim())); out.textContent = d.blocked ? "Blocked" : "Not on blocklist"; out.className = "pill " + (d.blocked ? "blocked" : "allowed"); }
  catch (err) { out.textContent = err.message; out.className = "pill bad"; }
};
</script></body></html>`;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    setRules(env);
    if (limited(request.headers.get("cf-connecting-ip") || "?")) return new Response("Too many requests", { status: 429 });
    if (url.pathname === "/") {
      return new Response(PAGE, { headers: { ...SECURITY, "content-type": "text/html; charset=utf-8", "x-frame-options": "DENY",
        "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'none'" } });
    }
    if (url.pathname.startsWith("/api/")) {
      if (!env.DASHBOARD_KEY || request.headers.get("x-api-key") !== env.DASHBOARD_KEY) return new Response("Unauthorized", { status: 401 });
      await ready(env, ctx);
      if (url.pathname === "/api/test") {
        const name = (url.searchParams.get("name") || "").toLowerCase().replace(/\.+$/, "");
        return Response.json({ blocked: isBlocked(name) });
      }
      const s = await stats(env);
      const db = dbError || readError;
      return Response.json({ status: F ? "synced" : "filter not loaded", blocked: F?.blocked ?? 0, whitelisted: F?.whitelisted ?? 0,
        builtAt: F?.builtAt ?? null, file: F?.file ?? null, syncedAt: checkedAt ? new Date(checkedAt).toISOString() : null,
        upstreams: upstreams.length, ips: F?.ips.size ?? 0, ipError, cached: cache.size, cacheHits, lastError, dbError: db, stored: !!env.DNS && !readError, ...s });
    }
    if (url.pathname === "/.well-known/odohconfigs") {
      try {
        const state = await getOdohState(env);
        return new Response(state.configsBytes, {
          headers: { ...SECURITY, "content-type": ODOH_CT_CFG, "cache-control": "public, max-age=86400" },
        });
      } catch {
        return new Response("ODoH key unavailable", { status: 500 });
      }
    }
    if (url.pathname === "/health") {
      await ready(env, ctx);
      return Response.json({
        status: F ? "synced" : "filter not loaded",
        odoh: true,
        blocked: F?.blocked ?? 0, whitelisted: F?.whitelisted ?? 0, ipLines: F?.ipLines ?? null,
        builtAt: F?.builtAt ?? null, file: F?.file ?? null, syncedAt: checkedAt ? new Date(checkedAt).toISOString() : null,
        upstreams: upstreams.length, ips: F?.ips.size ?? 0, ipError, cached: cache.size, cacheHits, lastError,
      });
    }
    // set the secret DNS_TOKEN to require /dns-query/<token>
    if (url.pathname !== (env.DNS_TOKEN ? "/dns-query/" + env.DNS_TOKEN : "/dns-query")) return new Response("Not found", { status: 404 });

    // ODoH (RFC 9230): POST with Content-Type: application/oblivious-dns-message
    const ct = (request.headers.get("content-type") || "").toLowerCase();
    if (request.method === "POST" && ct.includes(ODOH_CT_MSG)) {
      try {
        const raw = new Uint8Array(await request.arrayBuffer());
        return await handleOdohQuery(raw, env, ctx);
      } catch {
        return odohMsg("Bad request", 400);
      }
    }

    let q;
    try {
      if (request.method === "POST") q = new Uint8Array(await request.arrayBuffer());
      else if (request.method === "GET") {
        const b64 = url.searchParams.get("dns").replace(/-/g, "+").replace(/_/g, "/");
        q = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
      } else return new Response("Method not allowed", { status: 405 });
    } catch { return new Response("Bad request", { status: 400 }); }

    const res = await resolveDnsQuery(q, env, ctx);
    if (res.status) return new Response("Bad DNS query", { status: res.status });
    return dns(res.body, res.cache);
  },
};
