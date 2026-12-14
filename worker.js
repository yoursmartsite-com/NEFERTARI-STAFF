const PROJECT_ID = "field-guard-4cbb8";
const DB_URL = "https://field-guard-4cbb8-default-rtdb.europe-west1.firebasedatabase.app";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const TOKEN_LIFETIME = 8 * 60 * 60;

let cachedAccessToken = "";
let cachedAccessTokenUntil = 0;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Admin-Pin, Authorization",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}

function b64url(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeB64url(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

function pemToBytes(pem) {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----/g, "").replace(/-----END PRIVATE KEY-----/g, "").replace(/\s/g, "");
  return decodeB64url(body.replace(/\+/g, "-").replace(/\//g, "_"));
}

async function getGoogleAccessToken(env) {
  if (cachedAccessToken && Date.now() < cachedAccessTokenUntil) return cachedAccessToken;
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is missing");
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  if (!sa.client_email || !sa.private_key) throw new Error("Service account JSON is invalid");

  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  }));
  const unsigned = header + "." + claim;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  const assertion = unsigned + "." + b64url(new Uint8Array(signature));

  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const result = await response.json();
  if (!response.ok || !result.access_token) throw new Error("Google token exchange failed: " + (result.error_description || result.error || response.status));
  cachedAccessToken = result.access_token;
  cachedAccessTokenUntil = Date.now() + Math.max(60, Number(result.expires_in || 3600) - 120) * 1000;
  return cachedAccessToken;
}

async function firebaseRequest(env, path, method = "GET", data) {
  const token = await getGoogleAccessToken(env);
  const cleanPath = path.split("/").map(encodeURIComponent).join("/");
  const response = await fetch(DB_URL + "/" + cleanPath + ".json", {
    method,
    headers: {
      "Authorization": "Bearer " + token,
      ...(data === undefined ? {} : { "Content-Type": "application/json" })
    },
    body: data === undefined ? undefined : JSON.stringify(data)
  });
  const raw = await response.text();
  let result = null;
  try { result = raw ? JSON.parse(raw) : null; } catch { result = raw; }
  if (!response.ok) throw new Error("Firebase HTTP " + response.status + ": " + (typeof result === "string" ? result : JSON.stringify(result)));
  return result;
}

function safeEmployee(employee) {
  if (!employee) return null;
  const copy = { ...employee };
  delete copy.pin;
  delete copy.faceDescriptor;
  delete copy.faceConsentAt;
  delete copy.faceConsentVersion;
  delete copy.faceRef;
  return copy;
}

async function signSession(env, payload) {
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
  const secret = sa.private_key;
  if (!secret) throw new Error("Session signing key unavailable");
  const keyBytes = new TextEncoder().encode(secret);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const body = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + TOKEN_LIFETIME }));
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  return body + "." + b64url(new Uint8Array(sig));
}

async function verifySession(env, request) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
  if (!sa.private_key) return null;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(sa.private_key), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", key, decodeB64url(parts[1]), new TextEncoder().encode(parts[0]));
  if (!valid) return null;
  const payload = JSON.parse(new TextDecoder().decode(decodeB64url(parts[0])));
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000) || !payload.sub) return null;
  return payload;
}

async function readAttendanceState(env) {
  return await firebaseRequest(env, "attendance_system") || { employees: [], logs: [], leaves: [], attendanceDays: {}, settings: {} };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (path === "/" || path === "/health") {
        return json({
          service: "NEFERTARI STAFF API",
          status: "online",
          configured: Boolean(env.FIREBASE_SERVICE_ACCOUNT_JSON && env.ADMIN_PIN),
          project: PROJECT_ID,
          endpoints: ["/api/employee/login", "/api/employee/state", "/api/employee/location", "/api/admin/state"]
        });
      }

      if (path === "/api/employee/login" && request.method === "POST") {
        const body = await request.json();
        const pin = String(body.pin || "").trim();
        if (!/^\d{4,8}$/.test(pin)) return json({ error: "invalid_pin_format" }, 400);
        const state = await readAttendanceState(env);
        const employee = (state.employees || []).find(e => String(e.pin || "") === pin);
        if (!employee) return json({ error: "invalid_credentials" }, 401);
        const token = await signSession(env, { sub: String(employee.id), role: "employee" });
        return json({ token, employee: safeEmployee(employee), expiresIn: TOKEN_LIFETIME });
      }

      if (path === "/api/employee/state" && request.method === "GET") {
        const session = await verifySession(env, request);
        if (!session || session.role !== "employee") return json({ error: "unauthorized" }, 401);
        const state = await readAttendanceState(env);
        const employee = (state.employees || []).find(e => String(e.id) === session.sub);
        if (!employee) return json({ error: "employee_not_found" }, 404);
        const logs = (state.logs || []).filter(x => String(x.empId ?? x.employeeId ?? "") === session.sub);
        const leaves = (state.leaves || []).filter(x => String(x.empId ?? x.employeeId ?? "") === session.sub);
        return json({ employee: safeEmployee(employee), logs, leaves });
      }

      if (path === "/api/employee/location" && request.method === "PUT") {
        const session = await verifySession(env, request);
        if (!session || session.role !== "employee") return json({ error: "unauthorized" }, 401);
        const body = await request.json();
        const lat = Number(body.lat), lng = Number(body.lng);
        if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return json({ error: "invalid_location" }, 400);
        const state = await readAttendanceState(env);
        const employee = (state.employees || []).find(e => String(e.id) === session.sub);
        if (!employee) return json({ error: "employee_not_found" }, 404);
        const payload = {
          empId: session.sub,
          empName: String(employee.name || "").slice(0, 100),
          lat, lng,
          accuracy: Math.max(0, Math.min(10000, Number(body.accuracy) || 0)),
          distance: Math.max(0, Math.min(10000000, Number(body.distance) || 0)),
          inside: body.inside === true,
          updatedAt: Date.now()
        };
        await firebaseRequest(env, "live_locations/" + session.sub, "PUT", payload);
        return json({ ok: true, updatedAt: payload.updatedAt });
      }

      if (path === "/api/admin/state") {
        if (!env.ADMIN_PIN || request.headers.get("X-Admin-Pin") !== String(env.ADMIN_PIN)) return json({ error: "admin_unauthorized" }, 401);
        if (request.method === "GET") return json(await readAttendanceState(env));
        if (request.method === "PUT") {
          const body = await request.json();
          if (!body || !Array.isArray(body.employees) || !Array.isArray(body.logs)) return json({ error: "invalid_state_payload" }, 400);
          const cleanEmployees = body.employees.map(emp => {
            const copy = { ...emp };
            delete copy.faceDescriptor; delete copy.faceConsentAt; delete copy.faceConsentVersion; delete copy.faceRef;
            return copy;
          });
          const saved = {
            updatedAt: Date.now(),
            employees: cleanEmployees,
            logs: body.logs,
            leaves: Array.isArray(body.leaves) ? body.leaves : [],
            attendanceDays: body.attendanceDays && typeof body.attendanceDays === "object" ? body.attendanceDays : {}
          };
          await firebaseRequest(env, "attendance_system", "PUT", saved);
          return json({ ok: true, updatedAt: saved.updatedAt });
        }
        return json({ error: "method_not_allowed" }, 405);
      }

      if (path === "/api/admin/live-locations" && request.method === "GET") {
        if (!env.ADMIN_PIN || request.headers.get("X-Admin-Pin") !== String(env.ADMIN_PIN)) return json({ error: "admin_unauthorized" }, 401);
        return json(await firebaseRequest(env, "live_locations") || {});
      }

      return json({ error: "not_found" }, 404);
    } catch (error) {
      return json({ error: "server_error", message: String(error.message || error).slice(0, 500) }, 500);
    }
  }
};
