const TOKEN_TTL = 60;
const WINDOW_SECONDS = 1800;
const MAX_USERS_PER_IP = 5;
const JWT_TTL = 3600; // 1 hour
// One-time token = refresh token: long-lived so the app stays signed in
// across launches; single-use and rotated on every exchange.
const ONE_TIME_TOKEN_TTL = 30 * 24 * 3600; // 30 days
// "Rester connecté" cookie session — same 30-day window, sliding on use.
const SESSION_TTL = 30 * 24 * 3600;
const key = (kind, value) => new Request(`https://login-cache.invalid/${kind}/${encodeURIComponent(value)}`);
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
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
const read = async (request): Promise<any> => (await caches.default.match(request))?.json() || null;
const write = (request, value, ttl) => caches.default.put(request, new Response(JSON.stringify(value), {
  headers: { "Content-Type": "application/json", "Cache-Control": `max-age=${ttl}` },
}));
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
async function generateJWT(username, ip, secret, role = "student") {
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    sub: username,
    ip: ip,
    role,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + JWT_TTL,
    jti: crypto.randomUUID(),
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
  
  return `${data}.${encodedSignature}`;
}

// Verify JWT
async function verifyJWT(token, secret) {
  try {
    const [header, payload, signature] = token.split(".");
    const data = `${header}.${payload}`;
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    
    const signatureBytes = Uint8Array.from(atob(signature.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    const isValid = await crypto.subtle.verify("HMAC", key, signatureBytes, encoder.encode(data));
    
    if (!isValid) return null;
    
    const decodedPayload = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")));
    if (decodedPayload.exp < Math.floor(Date.now() / 1000)) return null;
    
    return decodedPayload;
  } catch (e) {
    return null;
  }
}

async function handle(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    if (request.method !== "POST") return ghost();
    const url = new URL(request.url);
    // Internal endpoints are only reachable through the AUTH_CLIENT_WORKER
    // service binding (hostname "authentication-client-worker"). Public
    // traffic hits the per-account workers.dev hostname instead.
    const isInternal = url.hostname === "authentication-client-worker";
    const body: any = await request.json().catch(() => null);
    // Service bindings can rewrite CF-Connecting-IP — internal callers forward
    // the real client IP in X-Lumaris-Client-IP, trusted only on binding calls.
    const ip = (isInternal && request.headers.get("X-Lumaris-Client-IP"))
      || request.headers.get("CF-Connecting-IP")
      || "unknown";

    if (isInternal && url.pathname === "/api/verify") {
      if (!body?.username || !body.token) return notFound();
      const record = await read(key("token", body.token || ""));
      if (!record || record.username !== body.username || record.ip !== ip || record.expires < Date.now()) {
        return notFound();
      }
      await caches.default.delete(key("token", body.token));
      return json({ valid: true });
    }

    // Vérifie le mot de passe étudiant courant (changement de mot de passe depuis
    // le site). Internal-only, limité par IP comme la connexion.
    if (isInternal && url.pathname === "/api/password/verify") {
      if (typeof body?.password !== "string" || !body.password) return notFound();
      const attemptsKey = key("password-attempts", ip);
      const attempts = await read(attemptsKey) || { count: 0 };
      if (attempts.count >= 10) return json({ error: "too_many_attempts" }, 429);
      const expected = await readSecret(env, "MAIN_PASSWORD");
      if (!expected) return json({ error: "unavailable" }, 503);
      if (!(await timingSafeEqualText(body.password, expected))) {
        attempts.count += 1;
        await write(attemptsKey, attempts, WINDOW_SECONDS);
        return json({ valid: false }, 403);
      }
      await caches.default.delete(attemptsKey);
      return json({ valid: true });
    }

    if (isInternal && url.pathname === "/api/renew-jwt") {
      if (!body?.username || !body.oneTimeToken) return notFound();
      
      // Verify one-time token
      const tokenRecord = await read(key("one-time-token", body.oneTimeToken));
      if (!tokenRecord || tokenRecord.username !== body.username || tokenRecord.ip !== ip || tokenRecord.expires < Date.now()) {
        return notFound();
      }
      
      // Generate new JWT
      const jwtSecret = await readSecret(env, "JWT_SECRET_KEY");
      if (!jwtSecret) {
        console.error("JWT_SECRET_KEY not configured");
        return json({ error: "unavailable" }, 503);
      }
      
      const jwt = await generateJWT(body.username, ip, jwtSecret, tokenRecord.role || "student");
      
      // Store JWT in cache
      const jwtKey = key("jwt", jwt);
      await write(jwtKey, { username: body.username, ip, role: tokenRecord.role || "student", expires: Date.now() + JWT_TTL * 1000 }, JWT_TTL);
      
      // Delete one-time token (it can only be used once)
      await caches.default.delete(key("one-time-token", body.oneTimeToken));
      
      // Generate new one-time token for next renewal (role preserved)
      const newOneTimeToken = `${crypto.randomUUID()}${crypto.randomUUID()}`;
      await write(key("one-time-token", newOneTimeToken), { username: body.username, ip, role: tokenRecord.role || "student", expires: Date.now() + ONE_TIME_TOKEN_TTL * 1000 }, ONE_TIME_TOKEN_TTL);
      
      return json({ jwt, oneTimeToken: newOneTimeToken, role: tokenRecord.role || "student" });
    }

    // ---- Persistent "rester connecté" sessions (internal only) ----
    // The website worker holds the sessionId in an HttpOnly cookie; these
    // endpoints create / resolve / revoke it. Resolve mints a fresh JWT +
    // rotated one-time token, exactly like /api/renew-jwt.

    if (isInternal && url.pathname === "/api/session/create") {
      if (!body?.username || !body?.oneTimeToken) return notFound();
      // The login-issued one-time token proves the credentials were just
      // checked — require it to be present, valid and matching.
      const tokenRecord = await read(key("one-time-token", body.oneTimeToken));
      if (!tokenRecord || tokenRecord.username !== body.username || tokenRecord.expires < Date.now()) {
        return notFound();
      }
      const sessionId = `${crypto.randomUUID()}${crypto.randomUUID()}`;
      await write(key("session", sessionId), {
        username: body.username,
        role: tokenRecord.role || "student",
        created: Date.now(),
        expires: Date.now() + SESSION_TTL * 1000,
      }, SESSION_TTL);
      return json({ sessionId });
    }

    if (isInternal && url.pathname === "/api/session/resolve") {
      if (!body?.sessionId || typeof body.sessionId !== "string") return notFound();
      const record = await read(key("session", body.sessionId));
      if (!record || record.expires < Date.now()) return notFound();
      // Sliding window: every use pushes the 30-day expiry forward.
      record.expires = Date.now() + SESSION_TTL * 1000;
      await write(key("session", body.sessionId), record, SESSION_TTL);

      const jwtSecret = await readSecret(env, "JWT_SECRET_KEY");
      if (!jwtSecret) {
        console.error("JWT_SECRET_KEY not configured");
        return json({ error: "unavailable" }, 503);
      }
      const role = record.role || "student";
      const jwt = await generateJWT(record.username, ip, jwtSecret, role);
      await write(key("jwt", jwt), { username: record.username, ip, role, expires: Date.now() + JWT_TTL * 1000 }, JWT_TTL);

      const oneTimeToken = `${crypto.randomUUID()}${crypto.randomUUID()}`;
      await write(key("one-time-token", oneTimeToken), { username: record.username, ip, role, expires: Date.now() + ONE_TIME_TOKEN_TTL * 1000 }, ONE_TIME_TOKEN_TTL);

      return json({ jwt, oneTimeToken, username: record.username, role });
    }

    if (isInternal && url.pathname === "/api/session/revoke") {
      if (!body?.sessionId || typeof body.sessionId !== "string") return notFound();
      await caches.default.delete(key("session", body.sessionId));
      return json({ revoked: true });
    }

    if (url.pathname !== "/api/login") return ghost();
    if (!body?.username || typeof body.username !== "string" || typeof body.password !== "string") return reject("invalid_payload");
    const ban = await read(key("ban", ip));
    if (ban?.until > Date.now()) return reject("ip_banned");
    
    // The iOS app authenticates with a shared app key instead of Turnstile —
    // it cannot render the widget. The website still requires Turnstile.
    const appKey = await readSecret(env, "APP_LOGIN_KEY");
    const isTrustedApp = !!appKey && body.appKey === appKey;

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
        if (!verifyResult.success) {
          console.warn("LOGIN_REJECTED:turnstile_failed");
          return ghost();
        }
      } catch (error) {
        console.warn("TURNSTILE_VERIFY_ERROR:", error.message);
        return ghost();
      }
    }
    
    const expectedUsername = (await readSecret(env, "MAIN_USERNAME"))?.trim();
    if (!expectedUsername) {
      console.error("LOGIN_REJECTED:missing_main_username");
      return ghost();
    }
    if (body.username.trim() !== expectedUsername) return reject("username_mismatch");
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
    if (body.password === expected) {
      role = "student";
    } else if (parentsExpected && body.password === parentsExpected) {
      role = "parent";
    } else {
      const attemptsKey = key("attempts", ip);
      const attempts = await read(attemptsKey) || { count: 0 };
      attempts.count += 1;
      await write(attemptsKey, attempts, WINDOW_SECONDS);
      if (attempts.count >= 10) await write(key("ban", ip), { until: Date.now() + 600000 }, 600);
      return reject("password_mismatch");
    }
    const attemptsKey = key("attempts", ip);
    await caches.default.delete(attemptsKey);
    const usersKey = key("users", ip);
    const users = await read(usersKey) || { values: [] };
    users.values = users.values.filter((entry) => Date.now() - entry.at < WINDOW_SECONDS * 1000);
    if (!users.values.some((entry) => entry.username === body.username)) users.values.push({ username: body.username, at: Date.now() });
    if (users.values.length > MAX_USERS_PER_IP) {
      await fetch(`https://main-client-worker.${body.username}-cloudflare-account.workers.dev/api/auth/invalidate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "ip_user_limit" }),
      }).catch(() => {});
      return reject("ip_user_limit");
    }
    await write(usersKey, users, WINDOW_SECONDS);
    
    // Generate one-time token
    const oneTimeToken = `${crypto.randomUUID()}${crypto.randomUUID()}`;
    await write(key("one-time-token", oneTimeToken), { username: body.username, ip, role, expires: Date.now() + ONE_TIME_TOKEN_TTL * 1000 }, ONE_TIME_TOKEN_TTL);
    
    // Generate initial JWT
    const jwtSecret = await readSecret(env, "JWT_SECRET_KEY");
    if (!jwtSecret) {
      console.error("JWT_SECRET_KEY not configured");
      return ghost();
    }
    
    const jwt = await generateJWT(body.username, ip, jwtSecret, role);
    await write(key("jwt", jwt), { username: body.username, ip, role, expires: Date.now() + JWT_TTL * 1000 }, JWT_TTL);
    
    return json({ jwt, oneTimeToken, role });
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      // Anything unexpected must look like the server is unreachable:
      // empty 404 without CORS — a network error for browser clients.
      console.warn("LOGIN_LOST:", error?.message || error);
      if (new URL(request.url).hostname === "authentication-client-worker") {
        return json({ error: "unavailable" }, 503);
      }
      return ghost();
    }
  },
};
