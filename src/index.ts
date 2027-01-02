import { sessions, fingerprint, isPasswordHash, SessionRegistry } from "./sessions.js";
export { SessionRegistry };

const JWT_TTL = 3600;
// Ceiling per account and ten-minute window, all networks combined. The
// per-network limit alone does not stop guesses spread over many addresses.
const ACCOUNT_ATTEMPTS = 100;
const SITE = "https://lumaris.fr.eu.org";
const corsHeaders = {
  "Access-Control-Allow-Origin": SITE,
  "Vary":"Origin",
  "X-Content-Type-Options":"nosniff",
  "Strict-Transport-Security":"max-age=31536000",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};
const notFound = () => new Response(null, {
  status: 404,
  headers: { "Cache-Control": "no-store" },
});
// Failure response: a bare 404 with NO CORS headers. Browser clients get a
// CORS/network error ("Failed to fetch") — indistinguishable from an
// unreachable or nonexistent worker. Non-browser clients just see an empty
// 404. Used for every login failure, bad payload and unexpected error.
const ghost = () => new Response(null, {
  status: 404,
  headers: { "Cache-Control": "no-store" },
});
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
});
async function readSecret(env, name) {
  const binding = env[name];
  if (typeof binding === "string") return binding;
  if (binding && typeof binding.get === "function") {
    try {
      return await binding.get();
    } catch (error) {
      console.warn(`LOGIN_REJECTED:${name.toLowerCase()}_unavailable`);
      return null;
    }
  }
  return null;
}
// Comparaison en temps constant de deux chaînes (via leurs empreintes SHA-256).
async function timingSafeEqualText(a, b) {
  const encoder = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  const xa = new Uint8Array(da);
  const xb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < xa.length; i++) diff |= xa[i] ^ xb[i];
  return diff === 0 && a.length === b.length;
}
// New passwords are stored hashed. A clear value set before this version, or
// typed in the Cloudflare dashboard, keeps working until the next change.
async function passwordMatches(env, password, stored) {
  return isPasswordHash(stored)
    ? await sessions(env,"password-check",{password,stored}) === true
    : timingSafeEqualText(password, stored);
}
const securityHex = bytes => [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
async function securityRequest(env, path, payload) {
  const secret = await readSecret(env, "SECURITY_SERVICE_SECRET");
  if (!secret || !env.SECURITY_CLIENT?.fetch) throw new Error("security_unavailable");
  const body = JSON.stringify(payload);
  const timestamp = String(Date.now());
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = securityHex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${body}`)));
  return env.SECURITY_CLIENT.fetch(new Request(`https://security-client-worker${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Lumaris-Timestamp": timestamp, "X-Lumaris-Signature": signature },
    body,
  }));
}
async function checkSecurityIp(env, ip) {
  const response = await securityRequest(env, "/internal/security/ip-check", { ip });
  if (!response.ok) throw new Error("security_unavailable");
  const result = await response.json();
  if (typeof result?.blocked !== "boolean") throw new Error("security_unavailable");
  return result.blocked;
}
async function emitSecurityEvent(env, signal, ip) {
  try {
    await securityRequest(env, "/internal/security/events", { signal, ip });
  } catch { /* Security event delivery is best effort; never logs login data. */ }
}
function reject(reason) {
  console.warn(`LOGIN_REJECTED:${reason}`);
  return ghost();
}

// Journal des tentatives de connexion dans la base `settings` partagée —
// lu par crons-client-worker pour détecter les attaques et notifier
// l'utilisateur, et par la route interne /api/logins pour l'historique
// « Connexions » de la page Compte. Best-effort : ne doit jamais faire
// échouer une connexion.
let loginSchemaReady = false;
async function ensureLoginSchema(db) {
  if (loginSchemaReady) return;
  await db.prepare(`CREATE TABLE IF NOT EXISTS login_attempts (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    network TEXT NOT NULL,
    outcome TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'web',
    account TEXT
  )`).run();
  await db.prepare(`CREATE INDEX IF NOT EXISTS idx_login_attempts_created ON login_attempts(created_at)`).run();
  // Networks refused by the owner of the account, as fingerprints too.
  await db.prepare(`CREATE TABLE IF NOT EXISTS blocked_networks (network TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
  loginSchemaReady = true;
}
async function logAttempt(env, network, outcome, channel, account) {
  try {
    const db = env.settings;
    if (!db?.prepare) return;
    await ensureLoginSchema(db);
    await db.prepare(
      `INSERT INTO login_attempts (id, network, outcome, channel, account) VALUES (?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), network, outcome, channel, account ?? null).run();
  } catch { /* best-effort */ }
}

// Log « special » observable dans Workers Observability : une ligne JSON
// par connexion réussie, sans stockage tiers. Le même événement est
// persisté dans login_attempts (D1 first-party) pour être relu par
// /api/logins — Observability n'est pas requêtable depuis un Worker.
function logLoginSuccess(account, role, channel, network) {
  console.log(JSON.stringify({
    lumaris_event: "login_success",
    v: 1,
    account,
    role,
    channel,
    network,
    ts: new Date().toISOString(),
  }));
}

// A database failure must not lock the owner out: the password still protects
// the account.
async function isNetworkBlocked(env, network) {
  try {
    await ensureLoginSchema(env.settings);
    return !!await env.settings.prepare("SELECT 1 AS blocked FROM blocked_networks WHERE network = ?").bind(network).first();
  } catch { return false; }
}

/** Blocks or unblocks the network of one line of the login history. */
async function changeNetwork(env, { seq, blocked }, current) {
  if (!Number.isSafeInteger(seq) || typeof blocked !== "boolean") return json({ error: "invalid_request" }, 400);
  await ensureLoginSchema(env.settings);
  const row: any = await env.settings.prepare("SELECT network FROM login_attempts WHERE rowid = ?").bind(seq).first();
  if (!row) return json({ error: "login_not_found" }, 404);
  if (blocked && row.network === current) return json({ error: "network_is_yours" }, 409);
  await env.settings.prepare(blocked
    ? "INSERT OR IGNORE INTO blocked_networks (network) VALUES (?)"
    : "DELETE FROM blocked_networks WHERE network = ?").bind(row.network).run();
  return json({ blocked });
}

// GET-like pagination over logins, newest first: successful ones only, or also
// the refused ones with `all`. `cursor` is the
// rowid of the last row of the previous page — each call is a single bounded
// query, so the scan never runs unbounded through the whole table.
async function listLogins(env, { cursor, limit, account, all }, current) {
  const db = env.settings;
  if (!db?.prepare) return { logins: [], nextCursor: null, hasMore: false };
  try {
    await ensureLoginSchema(db);
  } catch {
    return { logins: [], nextCursor: null, hasMore: false };
  }
  const pageSize = Math.min(Math.max(Number.parseInt(limit, 10) || 20, 1), 50);
  const after = /^\d+$/.test(String(cursor ?? "")) ? Number(cursor) : null;
  const sql = `SELECT rowid AS seq, created_at, channel, account, outcome, network,
       EXISTS (SELECT 1 FROM blocked_networks b WHERE b.network = login_attempts.network) AS blocked
     FROM login_attempts
    WHERE ${all === true ? "1 = 1" : "outcome = 'success'"}
      ${typeof account === "string" && account ? (all === true ? "AND (account = ? OR account IS NULL)" : "AND account = ?") : ""}
      ${after !== null ? "AND rowid < ?" : ""}
    ORDER BY rowid DESC
    LIMIT ?`;
  const binds = [];
  if (typeof account === "string" && account) binds.push(account);
  if (after !== null) binds.push(after);
  binds.push(pageSize + 1);
  const { results } = await db.prepare(sql).bind(...binds).all();
  const rows = (results || []).slice(0, pageSize);
  const hasMore = (results || []).length > pageSize;
  return {
    logins: rows.map((row) => ({
      seq: row.seq,
      at: row.created_at,
      channel: row.channel === "app" ? "app" : "web",
      account: row.account ?? null,
      ok: row.outcome === "success",
      // Short label: enough to recognise a network, not to find its address.
      network: String(row.network || "").slice(0, 6),
      blocked: !!row.blocked,
      current: row.network === current,
    })),
    nextCursor: rows.length ? String(rows[rows.length - 1].seq) : null,
    hasMore,
  };
}

// Generate JWT — role ("student" | "parent") rides inside the payload so
// downstream workers can scope what the session is allowed to do.
async function issue(record, secret) {
  if (!record) return notFound();
  const {username,role,sid,expires,oneTimeToken} = record;
  const header = { alg: "HS256", typ: "JWT" };
  const iat = Math.floor(Date.now()/1000);
  const payload = {
    sub:username, sid, role, iat, exp:Math.min(iat+JWT_TTL,Math.floor(expires/1000)),
    iss:"lumaris-auth", aud:"lumaris-account", jti:crypto.randomUUID()
  };
  const encodedHeader = btoa(JSON.stringify(header)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const encodedPayload = btoa(JSON.stringify(payload)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  
  const data = `${encodedHeader}.${encodedPayload}`;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  const encodedSignature = btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  
  return json({jwt:`${data}.${encodedSignature}`,oneTimeToken,username,role});
}

// Verify at the issuer. No other Worker needs access to the signing key.
async function validate(env, token) {
  if (typeof token !== "string" || token.length > 2048 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const [header,data,sig] = token.split(".");
  const secret = await readSecret(env,"JWT_SECRET_KEY");
  if (!secret) throw new Error("unavailable");
  const enc = new TextEncoder();
  const signingKey = await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["verify"]);
  const decode = str => atob(str.replace(/-/g,"+").replace(/_/g,"/"));
  let payload;
  try {
    const bytes = Uint8Array.from(decode(sig),c => c.charCodeAt(0));
    if (!await crypto.subtle.verify("HMAC",signingKey,bytes,enc.encode(header+"."+data))) return null;
    const meta = JSON.parse(decode(header));
    if (meta.alg !== "HS256" || meta.typ !== "JWT") return null;
    payload = JSON.parse(decode(data));
  } catch { return null; }
  const now = Math.floor(Date.now()/1000);
  if (!payload || payload.iss !== "lumaris-auth" || payload.aud !== "lumaris-account" ||
      !["student","parent"].includes(payload.role) || !payload.sid || !payload.sub ||
      !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
      payload.exp <= now || payload.iat > now+30 || payload.exp <= payload.iat ||
      payload.exp - payload.iat > JWT_TTL) return null;
  const {sid,sub,role} = payload;
  const active = await sessions(env,"check",{sid,username:sub,role});
  return active?.valid ? payload : null;
}

async function handle(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");
    const isInternal = url.origin === "https://authentication-client-worker";
    if (url.protocol !== "https:" || (origin !== null && origin !== SITE)) return ghost();
    if (request.method === "OPTIONS") return new Response(null, {status:204, headers:corsHeaders});
    if (request.method !== "POST" || (!isInternal && url.pathname !== "/api/login")) return ghost();
    if (Number(request.headers.get("Content-Length")) > 16384) return ghost();
    const reader = request.body?.getReader();
    if (!reader) return ghost();
    const bytes = new Uint8Array(16384);
    let offset = 0;
    for (;;) {
      const {done,value} = await reader.read();
      if (done) break;
      if (offset + value.length > bytes.length) { await reader.cancel(); return ghost(); }
      bytes.set(value,offset);
      offset += value.length;
    }
    const body = JSON.parse(new TextDecoder().decode(bytes.subarray(0,offset)));
    const ip = (isInternal && request.headers.get("X-Lumaris-Client-IP")) || request.headers.get("CF-Connecting-IP") || "unknown";


    // Vérifie le mot de passe étudiant courant (changement de mot de passe depuis
    // le site). Internal-only, limité par IP comme la connexion.
    if (isInternal && url.pathname === "/api/password/verify") {
      if (typeof body?.password !== "string" || !body.password) return notFound();
      const network = await fingerprint(ip);
      if (!await sessions(env,"attempt",{network})) return json({error:"too_many_attempts"},429);
      const parent = body.role === "parent";
      const expected = await readSecret(env, parent ? "PARENTS_PASSWORD" : "MAIN_PASSWORD");
      // The parent password is optional: nothing can match when it is unset.
      if (!expected) return parent ? json({ valid: false }, 403) : json({ error: "unavailable" }, 503);
      if (!(await passwordMatches(env, body.password, expected))) {
        return json({ valid: false }, 403);
      }
      await sessions(env,"clearAttempts",{network});
      return json({ valid: true });
    }

    if (isInternal) {
      switch (url.pathname) {
        // main-client-worker stores this hash, never the password itself.
        case "/api/password/hash": {
          if (typeof body?.password !== "string" || !body.password || body.password.length > 200) return notFound();
          const {hash} = await sessions(env,"password-hash",{password:body.password});
          return isPasswordHash(hash) && await passwordMatches(env,body.password,hash)
            ? json({hash}) : json({error:"unavailable"},503);
        }
        case "/api/session/files-grant":
          return json(await sessions(env,"files-grant",{sid:body.sid,proof:body.previous}) || {valid:false});
        case "/api/session/files-check":
          return json(await sessions(env,"files-check",{proof:body.grant}) || {valid:false});
        case "/api/session/reset":
          return json(await sessions(env,"reset",{}));
        case "/api/session/reset-role": {
          const result = await sessions(env,"reset-role",{role:body.role});
          return result ? json(result) : notFound();
        }
        case "/api/session/check":
          {
          const payload = await validate(env,body.token);
          return json(payload ? {valid:true,payload} : {valid:false});
        }
        case "/api/session/logout":
          return json(await sessions(env,"logout",{sid:body.sid}) || {revoked:false});
        case "/api/session/create": {
          const result = await sessions(env,"remember",{username:body.username,proof:body.oneTimeToken});
          return result ? json(result) : notFound();
        }
        case "/api/session/revoke":
          await sessions(env,"revoke",{proof:body.sessionId});
          return json({revoked:true});
        case "/api/session/resolve":
        case "/api/renew-jwt": {
          const secret = await readSecret(env,"JWT_SECRET_KEY");
          if (!secret) return json({error:"unavailable"},503);
          const renew = url.pathname === "/api/renew-jwt";
          const record = await sessions(env,renew ? "renew" : "resolve",{
            username:body.username,proof:renew ? body.oneTimeToken : body.sessionId
          });
          return issue(record,secret);
        }
        case "/api/logins":
          return json(await listLogins(env, body ?? {}, await fingerprint(ip)));
        case "/api/logins/block":
   return changeNetwork(env, body ?? {}, await fingerprint(ip));
        default: return notFound();
      }
    }

    if (url.pathname !== "/api/login") return ghost();

    // Empreinte réseau (jamais l'IP en clair) — sert au rate-limit ET au journal.
    const network = await fingerprint(ip);
    if (await isNetworkBlocked(env, network)) return reject("network_blocked");
    try {
      if (await checkSecurityIp(env, ip)) return reject("security_network_blocked");
    } catch {
      // The service binding is part of the rollout contract. Fail closed if
      // the block check cannot be authenticated or answered.
      return reject("security_unavailable");
    }

    // The iOS app authenticates with a shared app key instead of Turnstile —
    // it cannot render the widget. The website still requires Turnstile.
    const appKey = await readSecret(env, "APP_LOGIN_KEY");
    const isTrustedApp = !origin && !!appKey && typeof body.appKey === "string" && await timingSafeEqualText(body.appKey,appKey);
    const attemptChannel = isTrustedApp ? "app" : "web";

    if (!body?.username || typeof body.username !== "string" || typeof body.password !== "string") {
      await logAttempt(env, network, "invalid_payload", attemptChannel, null);
      return reject("invalid_payload");
    }

    // Verify Turnstile token (required for the website)
    if (!isTrustedApp) {
      if (!body.turnstileToken) {
        console.warn("LOGIN_REJECTED:missing_turnstile");
        await logAttempt(env, network, "missing_turnstile", attemptChannel, null);
        return ghost();
      }

      try {
        const turnstileSecret = await readSecret(env, "TURNSTILE_SECRET_KEY");
        if (!turnstileSecret) {
          console.error("TURNSTILE_SECRET_KEY not configured");
          return ghost();
        }

        const verifyResponse = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            secret: turnstileSecret,
            response: body.turnstileToken,
            remoteip: ip,
          }),
        });
        const verifyResult: any = await verifyResponse.json();
        if (!verifyResult.success || verifyResult.hostname !== new URL(SITE).hostname) {
          console.warn("LOGIN_REJECTED:turnstile_failed");
          await logAttempt(env, network, "turnstile_failed", attemptChannel, null);
          return ghost();
        }
      } catch (error) {
        console.warn("TURNSTILE_VERIFY_ERROR");
        await logAttempt(env, network, "turnstile_error", attemptChannel, null);
        return ghost();
      }
    }

    if (!await sessions(env,"attempt",{network})) {
      await logAttempt(env, network, "rate_limited", attemptChannel, null);
      return reject("rate_limited");
    }
    const expectedUsername = (await readSecret(env, "MAIN_USERNAME"))?.trim();
    if (!expectedUsername) {
      console.error("LOGIN_REJECTED:missing_main_username");
      return ghost();
    }
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(body.username) || body.username !== expectedUsername) {
      await logAttempt(env, network, "username_mismatch", attemptChannel, expectedUsername);
      await emitSecurityEvent(env, "login_failure", ip);
      return reject("username_mismatch");
    }
    const accountKey = await fingerprint("account:" + expectedUsername);
    if (!await sessions(env,"attempt",{network:accountKey,limit:ACCOUNT_ATTEMPTS})) {
      await logAttempt(env, network, "rate_limited", attemptChannel, expectedUsername);
      return reject("account_rate_limited");
    }
    const expected = await readSecret(env, "MAIN_PASSWORD");
    if (!expected) {
      console.error("LOGIN_REJECTED:missing_main_password");
      return ghost();
    }
    // Parents share the username but authenticate with their own password —
    // the role is baked into the JWT so the site can redirect them to the
    // parent space and scope their API access.
    const parentsExpected = await readSecret(env, "PARENTS_PASSWORD");
    let role = "student";
    const studentOk = await passwordMatches(env,body.password,expected);
    const parentOk = await passwordMatches(env,body.password,parentsExpected || expected);
    if (studentOk) {
      role = "student";
    } else if (parentsExpected && parentOk) {
      role = "parent";
    } else {
      await logAttempt(env, network, "password_mismatch", attemptChannel, expectedUsername);
      await emitSecurityEvent(env, "login_failure", ip);
      return reject("password_mismatch");
    }
    await logAttempt(env, network, "success", attemptChannel, expectedUsername);
    await emitSecurityEvent(env, "login_success", ip);
    logLoginSuccess(expectedUsername, role, attemptChannel, network);
    await sessions(env,"clearAttempts",{network});
    const jwtSecret = await readSecret(env,"JWT_SECRET_KEY");
    if (!jwtSecret) return ghost();
    return issue(await sessions(env,"start",{username:expectedUsername,role}),jwtSecret);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      // Anything unexpected must look like the server is unreachable:
      // empty 404 without CORS — a network error for browser clients.
      console.warn("AUTH_UNAVAILABLE");
      if (new URL(request.url).hostname === "authentication-client-worker") {
        return json({ error: "unavailable" }, 503);
      }
      return ghost();
    }
  },
};
