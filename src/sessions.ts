// One serialized store per account. The browser only receives opaque proofs.
// A family links the login, remembered device and concurrent tab renewals.
const LIFETIME = 30 * 86400_000;
const HOUR = 3600_000;
const SID = /^[0-9a-f-]{36}$/;
const proof = sid => sid + "." + crypto.randomUUID() + crypto.randomUUID();

export async function fingerprint(value) {
  const digest = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), x => x.toString(16).padStart(2,"0")).join("");
}

// Password hashes: pbkdf2-sha256$<rounds>$<iterations>$<salt>$<key>.
// Workers cap one PBKDF2 call at 100,000 iterations, so each round derives
// from the previous key. The work runs in the Durable Object, whose CPU
// budget is far above the one of a login request.
const HASH_PREFIX = "pbkdf2-sha256$";
const HASH_FORMAT = /^pbkdf2-sha256\$([1-9]\d?)\$([1-9]\d{3,5})\$([A-Za-z0-9+/]{22}==)\$([A-Za-z0-9+/]{43}=)$/;
const HASH_ROUNDS = 6;
const HASH_ITERATIONS = 100_000;
const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (text: string) => Uint8Array.from(atob(text), c => c.charCodeAt(0));

export const isPasswordHash = value => typeof value === "string" && value.startsWith(HASH_PREFIX);

async function derive(password: string, salt: Uint8Array, rounds: number, iterations: number) {
  let key: Uint8Array = new TextEncoder().encode(password);
  for (let i = 0; i < rounds; i++) {
    const material = await crypto.subtle.importKey("raw", key as any, "PBKDF2", false, ["deriveBits"]);
    key = new Uint8Array(await crypto.subtle.deriveBits(
      {name:"PBKDF2", hash:"SHA-256", salt:salt as any, iterations}, material, 256));
  }
  return key;
}

async function hashPassword(password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await derive(password, salt, HASH_ROUNDS, HASH_ITERATIONS);
  return `${HASH_PREFIX}${HASH_ROUNDS}$${HASH_ITERATIONS}$${toBase64(salt)}$${toBase64(key)}`;
}

async function matchesHash(password: string, stored: string) {
  const parts = HASH_FORMAT.exec(stored);
  if (!parts || Number(parts[2]) > HASH_ITERATIONS) return false;
  const expected = fromBase64(parts[4]);
  const actual = await derive(password, fromBase64(parts[3]), Number(parts[1]), Number(parts[2]));
  let diff = actual.length ^ expected.length;
  for (let i = 0; i < expected.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}

export async function sessions(env, operation, input) {
  const binding = env.AUTH_STATE;
  const name = operation === "attempt" || operation === "clearAttempts" ? "attempts"
    : operation.startsWith("password-") ? "passwords" : "account-sessions";
  const store = binding.get(binding.idFromName(name));
  const response = await store.fetch("https://sessions.internal/"+operation,{
    method:"POST", body:JSON.stringify(input),
  });
  if (!response.ok) throw new Error("session service unavailable");
  return response.json();
}

export class SessionRegistry {
  storage: DurableObjectStorage;
  constructor(state: DurableObjectState) { this.storage = state.storage; }

  async fetch(request: Request) {
    const op = new URL(request.url).pathname.slice(1);
    const input:any = await request.json();
    const now = Date.now();
    // Nothing is stored here: the password only lives for this computation.
    if (op === "password-hash") return Response.json({hash:await hashPassword(String(input.password))});
    if (op === "password-check") return Response.json(await matchesHash(String(input.password), String(input.stored)));
    // Separate from user sessions, so a sign-out cannot reset throttling.
    // Reserve a slot before checking the password, including concurrent calls.
    if (op === "attempt" || op === "clearAttempts") {
      const key = input.network;
      if (!/^[a-f0-9]{64}$/.test(key)) return Response.json(false);
      const limit = Number.isSafeInteger(input.limit) && input.limit > 0 ? input.limit : 10;
      return Response.json(await this.storage.transaction(async tx => {
        if (op === "clearAttempts") {
          await tx.delete(key);
          return true;
        }
        let bucket = await tx.get<{expires:number,count:number}>(key);
        if (!bucket || bucket.expires <= now) bucket = {expires:now+600_000,count:0};
        if (bucket.count >= limit) return false;
        bucket.count++;
        await tx.put(key,bucket);
        if (!await tx.getAlarm()) await tx.setAlarm(bucket.expires);
        return true;
      }));
    }
    const sid = op === "start" ? crypto.randomUUID() : input.sid || String(input.proof || "").split(".")[0];
    if (op === "reset") {
      await this.storage.deleteAll();
      return Response.json({revoked:true});
    }
    // A changed parent password ends parent sessions, not the student's.
    if (op === "reset-role") {
      if (!["student","parent"].includes(input.role)) return Response.json(null);
      await this.storage.transaction(async tx => {
        const entries = await tx.list<{role:string}>();
        const ids = [...entries].filter(([,row]) => row.role === input.role).map(([id]) => id);
        for (let i=0; i<ids.length; i+=128) await tx.delete(ids.slice(i,i+128));
      });
      return Response.json({revoked:true});
    }
    if (!SID.test(sid)) return Response.json(null);
    const hash = await fingerprint(input.proof || "");
    const next = proof(sid);
    const nextHash = await fingerprint(next);
    const result = await this.storage.transaction(async tx => {
      const row:any = op === "start"
        ? {username:input.username, role:input.role, expires:now + LIFETIME, refresh:[]}
        : await tx.get(sid);
      if (!row || row.expires <= now) return null;
      if (op === "files-grant") {
        if (row.role !== "student") return null;
        if (row.files === hash) return {grant:input.proof,expires:row.expires};
        row.files = nextHash;
        await tx.put(sid,row);
        return {grant:next,expires:row.expires};
      }
      if (op === "files-check") {
        return row.role === "student" && row.files === hash ? {valid:true} : null;
      }
      if (op === "check") return {valid:row.username === input.username && row.role === input.role};
      if (op === "logout" || op === "revoke") {
        if (op === "revoke" && row.cookie !== hash) return null;
        await tx.delete(sid);
        return {revoked:true};
      }
      if (op === "remember" || op === "renew") {
        const index = row.refresh.indexOf(hash);
        if (index < 0 || input.username !== row.username) return null;
        if (op === "remember") {
          if (row.cookie) return null;
          row.cookie = nextHash;
          await tx.put(sid,row);
          return {sessionId:next};
        }
        row.refresh.splice(index,1);
      } else if (op === "resolve") {
        if (row.cookie !== hash) return null;
      } else if (op !== "start") return null;
      row.refresh = [...row.refresh.slice(-11),nextHash];
      await tx.put(sid,row);
      if (op === "start" && !await tx.getAlarm()) await tx.setAlarm(now+HOUR);
      return {sid,username:row.username,role:row.role,expires:row.expires,oneTimeToken:next};
    });
    return Response.json(result);
  }

  async alarm() {
    const now = Date.now();
    await this.storage.transaction(async tx => {
      const entries = await tx.list<{expires:number}>();
      const expired = [...entries].filter(([,row]) => row.expires <= now).map(([id]) => id);
      for (let i=0; i<expired.length; i+=128) await tx.delete(expired.slice(i,i+128));
      if (entries.size > expired.length) {
        let next = now + HOUR;
        for (const row of entries.values()) if (row.expires > now) next = Math.min(next,row.expires);
        await tx.setAlarm(next);
      }
    });
  }
}
