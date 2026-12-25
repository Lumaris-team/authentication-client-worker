import { sessions, fingerprint, SessionRegistry } from "./sessions.js";
export { SessionRegistry };

const JWT_TTL = 3600;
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
function reject(reason) {
  console.warn(`LOGIN_REJECTED:${reason}`);
  return ghost();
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
      const expected = await readSecret(env, "MAIN_PASSWORD");
      if (!expected) return json({ error: "unavailable" }, 503);
      if (!(await timingSafeEqualText(body.password, expected))) {
        return json({ valid: false }, 403);
      }
      await sessions(env,"clearAttempts",{network});
      return json({ valid: true });
    }

    if (isInternal) {
      switch (url.pathname) {
        case "/api/session/files-grant":
          return json(await sessions(env,"files-grant",{sid:body.sid,proof:body.previous}) || {valid:false});
        case "/api/session/files-check":
          return json(await sessions(env,"files-check",{proof:body.grant}) || {valid:false});
        case "/api/session/reset":
          return json(await sessions(env,"reset",{}));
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
        default: return notFound();
      }
    }

    if (url.pathname !== "/api/login") return ghost();
    if (!body?.username || typeof body.username !== "string" || typeof body.password !== "string") return reject("invalid_payload");

    
    // The iOS app authenticates with a shared app key instead of Turnstile —
    // it cannot render the widget. The website still requires Turnstile.
    const appKey = await readSecret(env, "APP_LOGIN_KEY");
    const isTrustedApp = !origin && !!appKey && typeof body.appKey === "string" && await timingSafeEqualText(body.appKey,appKey);

    // Verify Turnstile token (required for the website)
    if (!isTrustedApp) {
      if (!body.turnstileToken) {
        console.warn("LOGIN_REJECTED:missing_turnstile");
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
          return ghost();
        }
      } catch (error) {
        console.warn("TURNSTILE_VERIFY_ERROR");
        return ghost();
      }
    }
    
    const network = await fingerprint(ip);
    if (!await sessions(env,"attempt",{network})) return reject("rate_limited");
    const expectedUsername = (await readSecret(env, "MAIN_USERNAME"))?.trim();
    if (!expectedUsername) {
      console.error("LOGIN_REJECTED:missing_main_username");
      return ghost();
    }
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(body.username) || body.username !== expectedUsername) return reject("username_mismatch");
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
    const studentOk = await timingSafeEqualText(body.password,expected);
    const parentOk = await timingSafeEqualText(body.password,parentsExpected || expected);
    if (studentOk) {
      role = "student";
    } else if (parentsExpected && parentOk) {
      role = "parent";
    } else {
      return reject("password_mismatch");
    }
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
