const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

// Sign-in for a confidential client. The browser only navigates to /login.
// This process reads the client secret from .env, redirects the user to HERE,
// exchanges the authorization code, checks the ID token, and calls UserInfo
// with the access token. The page shows the scopes and the UserInfo claims.
// The secret and the access token never go to the browser.

const USER_CLAIMS = ['sub', 'email', 'preferred_username', 'given_name', 'family_name', 'name'];
const PENDING_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_SECONDS = 8 * 60 * 60;

const loadEnvFile = () => {
    const file = path.join(__dirname, '.env');
    if (!fs.existsSync(file)) return;
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq === -1) continue;
        const key = trimmed.slice(0, eq).trim().replace(/^export\s+/, '');
        let value = trimmed.slice(eq + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
            value = value.slice(1, -1);
        }
        if (process.env[key] === undefined) process.env[key] = value;
    }
};

const required = (key) => {
    const value = process.env[key]?.trim();
    if (!value) throw new Error(`Set ${key} in .env`);
    return value;
};

// ISSUER, CLIENT_ID, and CLIENT_SECRET come from the organization admin.
// ISSUER is the organization URL, such as https://acme.is.here.io.
// REDIRECT_URI must match the registered redirect URI exactly.
const loadConfig = () => {
    loadEnvFile();
    const issuer = required('ISSUER').replace(/\/+$/, '');
    let issuerOrigin;
    try {
        issuerOrigin = new URL(issuer).origin;
    } catch {
        throw new Error('ISSUER must be an absolute URL, such as https://acme.is.here.io');
    }
    const port = Number(process.env.PORT || 8765);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be a whole number from 1 to 65535');
    const redirectUri = required('REDIRECT_URI');
    try {
        const redirectUrl = new URL(redirectUri);
        if (redirectUrl.protocol !== 'http:' && redirectUrl.protocol !== 'https:') throw new Error('bad protocol');
    } catch {
        throw new Error('REDIRECT_URI must be an absolute http or https URL.');
    }
    return {
        issuer,
        issuerOrigin,
        clientId: required('CLIENT_ID'),
        clientSecret: required('CLIENT_SECRET'),
        redirectUri,
        scopes: (process.env.SCOPES || '').trim() || 'openid profile email',
        port,
    };
};

let config;
try {
    config = loadConfig();
} catch (error) {
    console.error(error instanceof Error ? error.message : 'Could not read .env');
    process.exit(1);
}
// Sign-ins that have not finished, keyed by the state value sent to HERE.
const pendingLogins = new Map();
// This app's own sessions. The ID token lasts 10 minutes and is not the session.
const sessions = new Map();

const randomId = () => crypto.randomBytes(32).toString('base64url');

const same = (left, right) => {
    const a = Buffer.from(String(left));
    const b = Buffer.from(String(right));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const readCookie = (req, name) => {
    const header = req.headers.cookie;
    if (!header) return undefined;
    for (const part of header.split(';')) {
        const [rawKey, ...rest] = part.trim().split('=');
        if (rawKey === name) return decodeURIComponent(rest.join('='));
    }
    return undefined;
};

const sendJson = (res, status, body) => {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
    });
    res.end(payload);
};

const sendFile = (res, file, type) => {
    const body = fs.readFileSync(path.join(__dirname, 'public', file));
    res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-store' });
    res.end(body);
};

const redirect = (res, location, cookie) => {
    res.writeHead(302, {
        Location: location,
        'Cache-Control': 'no-store',
        ...(cookie ? { 'Set-Cookie': cookie } : {}),
    });
    res.end();
};

const clearLoginCookie = 'login=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0';

const redirectError = (res, error, description, cookie) => {
    const target = new URL('/', `http://127.0.0.1:${config.port}`);
    target.searchParams.set('error', String(error).slice(0, 80));
    if (description) target.searchParams.set('error_description', String(description).slice(0, 180));
    redirect(res, `${target.pathname}${target.search}`, cookie);
};

const requestPath = (req) => {
    try {
        return new URL(req.url || '/', `http://127.0.0.1:${config.port}`).pathname;
    } catch {
        return undefined;
    }
};

const dropExpired = (store, now) => {
    for (const [id, entry] of store) {
        if (entry.expiresAt <= now) store.delete(id);
    }
};

const fetchJson = async (url) => {
    const endpoint = new URL(url);
    if (endpoint.origin !== config.issuerOrigin) throw new Error('Discovery returned an endpoint on another host.');
    const response = await fetch(endpoint, {
        headers: { Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) throw new Error(`Request to ${endpoint.pathname} failed (${response.status}).`);
    return response.json();
};

// Discovery publishes the current endpoint URLs. Each one must be on the issuer,
// so the client secret and the access token are never sent to another host.
const loadDiscovery = async () => {
    const metadata = await fetchJson(new URL('/.well-known/openid-configuration', `${config.issuer}/`));
    if (typeof metadata.issuer !== 'string' || metadata.issuer.replace(/\/+$/, '') !== config.issuer) {
        throw new Error('Discovery issuer does not match ISSUER.');
    }
    for (const field of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint']) {
        if (typeof metadata[field] !== 'string') throw new Error('OpenID discovery is missing endpoints.');
        if (new URL(metadata[field]).origin !== config.issuerOrigin) throw new Error('Discovery returned an endpoint on another host.');
    }
    return metadata;
};

// HERE signs the ID token with the organization's ES256 key from jwks_uri.
// Check the signature, then iss, aud, exp, and the nonce from this sign-in.
// Identify the person by sub. HERE does not verify email addresses.
const verifyIdToken = async (idToken, { issuer, nonce, jwksUri }) => {
    const parts = typeof idToken === 'string' ? idToken.split('.') : [];
    if (parts.length !== 3) throw new Error('ID token could not be checked.');
    let header;
    let payload;
    try {
        header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
        throw new Error('ID token could not be checked.');
    }
    if (header.alg !== 'ES256' || typeof header.kid !== 'string') throw new Error('ID token could not be checked.');

    const jwks = await fetchJson(jwksUri);
    const jwk = Array.isArray(jwks.keys) ? jwks.keys.find((key) => key?.kid === header.kid && key.kty === 'EC' && key.crv === 'P-256') : undefined;
    if (!jwk) throw new Error('Signing key was not found.');

    let valid = false;
    try {
        const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
        valid = crypto.verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'));
    } catch {
        valid = false;
    }
    if (!valid) throw new Error('ID token signature could not be verified.');
    if (payload.iss !== issuer) throw new Error('ID token issuer does not match this organization.');
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audiences.includes(config.clientId)) throw new Error('ID token audience does not match this client.');
    if (typeof payload.exp !== 'number' || payload.exp + 60 < Math.floor(Date.now() / 1000)) throw new Error('ID token is expired.');
    if (!same(payload.nonce, nonce)) throw new Error('ID token nonce does not match.');
    if (typeof payload.sub !== 'string' || !payload.sub) throw new Error('ID token is missing sub.');
    return payload;
};

// UserInfo returns the user claims for the access token. The sub must match the ID token.
const fetchUserInfo = async (userinfoEndpoint, accessToken) => {
    const endpoint = new URL(userinfoEndpoint);
    if (endpoint.origin !== config.issuerOrigin) throw new Error('Discovery returned an endpoint on another host.');
    if (typeof accessToken !== 'string' || !accessToken) throw new Error('The token response had no access token.');
    const response = await fetch(endpoint, {
        headers: { Accept: 'application/json', Authorization: `Bearer ${accessToken}` },
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error('UserInfo could not be loaded.');
    return body;
};

const userFromClaims = (payload) => {
    const user = {};
    for (const claim of USER_CLAIMS) {
        if (typeof payload[claim] === 'string' && payload[claim]) user[claim] = payload[claim];
    }
    return user;
};

// Send the browser to HERE with a full-page redirect. Do not use an iframe:
// the browser will not send the HERE session cookie from one. state and PKCE
// S256 are required on every authorize request, including a confidential client.
const startLogin = async (res) => {
    const now = Date.now();
    dropExpired(pendingLogins, now);
    const metadata = await loadDiscovery();
    const state = randomId();
    const nonce = randomId();
    const loginId = randomId();
    // The challenge is the SHA-256 of this verifier. The verifier is sent only when exchanging the code.
    const verifier = randomId();
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    // The login cookie ties this state to the browser that started sign-in.
    pendingLogins.set(state, { verifier, nonce, loginId, issuer: metadata.issuer, expiresAt: now + PENDING_TTL_MS });

    const authorize = new URL(metadata.authorization_endpoint);
    authorize.searchParams.set('response_type', 'code');
    authorize.searchParams.set('client_id', config.clientId);
    authorize.searchParams.set('redirect_uri', config.redirectUri);
    authorize.searchParams.set('scope', config.scopes);
    authorize.searchParams.set('state', state);
    authorize.searchParams.set('nonce', nonce);
    authorize.searchParams.set('code_challenge', challenge);
    authorize.searchParams.set('code_challenge_method', 'S256');
    redirect(res, authorize.toString(), `login=${loginId}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${PENDING_TTL_MS / 1000}`);
};

const finishLogin = async (req, res) => {
    const query = new URL(req.url, `http://127.0.0.1:${config.port}`).searchParams;
    const states = query.getAll('state');
    const pending = states.length === 1 ? pendingLogins.get(states[0]) : undefined;
    const loginId = readCookie(req, 'login');
    // Leave the pending sign-in in place when the cookie does not match, so the original browser can still finish.
    if (!pending || pending.expiresAt <= Date.now() || !loginId || !same(loginId, pending.loginId)) {
        redirectError(res, 'invalid_state', 'Start sign-in again.');
        return;
    }
    pendingLogins.delete(states[0]);
    if (query.get('error')) {
        redirectError(res, query.get('error'), query.get('error_description') || '', clearLoginCookie);
        return;
    }
    const code = query.get('code');
    if (!code || query.getAll('code').length !== 1) {
        redirectError(res, 'invalid_request', 'The sign-in response had no authorization code.', clearLoginCookie);
        return;
    }

    const metadata = await loadDiscovery();
    // client_secret_post puts the secret in the form body, with the same redirect URI and the PKCE verifier.
    const tokenResponse = await fetch(metadata.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: new URLSearchParams({
            grant_type: 'authorization_code',
            code,
            redirect_uri: config.redirectUri,
            client_id: config.clientId,
            client_secret: config.clientSecret,
            code_verifier: pending.verifier,
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(10000),
    });
    const token = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok) {
        redirectError(res, token.error || 'token_error', token.error_description || 'The code could not be exchanged.', clearLoginCookie);
        return;
    }

    const payload = await verifyIdToken(token.id_token, { issuer: pending.issuer, nonce: pending.nonce, jwksUri: metadata.jwks_uri });
    const userinfo = await fetchUserInfo(metadata.userinfo_endpoint, token.access_token);
    if (typeof userinfo.sub !== 'string' || !same(userinfo.sub, payload.sub)) {
        throw new Error('UserInfo subject does not match the ID token.');
    }
    const scope = typeof token.scope === 'string' && token.scope.trim() ? token.scope : config.scopes;
    // Remember the scopes and UserInfo claims. The access token is not stored.
    // Drop sessions whose cookies have already expired so the map does not grow forever.
    dropExpired(sessions, Date.now());
    const sessionId = randomId();
    sessions.set(sessionId, {
        scopes: scope.split(/\s+/).filter(Boolean),
        user: userFromClaims(userinfo),
        expiresAt: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
    redirect(res, '/', [`sid=${sessionId}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SECONDS}`, clearLoginCookie]);
};

const currentSession = (req) => {
    const id = readCookie(req, 'sid');
    if (!id) return undefined;
    const session = sessions.get(id);
    if (!session) return undefined;
    if (session.expiresAt <= Date.now()) {
        sessions.delete(id);
        return undefined;
    }
    return session;
};

const route = async (req, res) => {
    const pathname = requestPath(req);
    if (!pathname) return sendJson(res, 400, { error: 'bad_request' });
    if (req.method === 'GET' && pathname === '/') return sendFile(res, 'index.html', 'text/html; charset=utf-8');
    if (req.method === 'GET' && pathname === '/app.js') return sendFile(res, 'app.js', 'text/javascript; charset=utf-8');
    if (req.method === 'GET' && pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
    }
    if (req.method === 'GET' && pathname === '/api/me') {
        const session = currentSession(req);
        if (!session) return sendJson(res, 401, { error: 'signed_out' });
        return sendJson(res, 200, { scopes: session.scopes, user: session.user });
    }
    // Ends this app's session only. The user stays signed in to HERE.
    if (req.method === 'POST' && pathname === '/logout') {
        const id = readCookie(req, 'sid');
        if (id) sessions.delete(id);
        res.writeHead(204, {
            'Cache-Control': 'no-store',
            'Set-Cookie': 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',
        });
        res.end();
        return;
    }
    if (req.method === 'GET' && pathname === '/login') return startLogin(res);
    if (req.method === 'GET' && pathname === '/callback') return finishLogin(req, res);
    sendJson(res, 404, { error: 'not_found' });
};

const server = http.createServer((req, res) => {
    route(req, res).catch((error) => {
        const message = error instanceof Error ? error.message : 'Sign-in failed.';
        console.error(message);
        if (res.headersSent) return;
        const pathname = requestPath(req);
        if (!pathname) return sendJson(res, 400, { error: 'bad_request' });
        if (pathname === '/login' || pathname === '/callback') {
            redirectError(res, 'sign_in_failed', message);
            return;
        }
        sendJson(res, 500, { error: 'server_error' });
    });
});

// Hosting platforms need HOST=0.0.0.0 so their proxy can reach the server.
server.listen(config.port, process.env.HOST || '127.0.0.1', () => {
    const redirectUrl = new URL(config.redirectUri);
    const redirectPort = Number(redirectUrl.port || (redirectUrl.protocol === 'https:' ? 443 : 80));
    if (redirectPort !== config.port) {
        console.warn(`PORT is ${config.port}, but REDIRECT_URI uses port ${redirectPort}. Use the same port in both.`);
    }
    console.log(`Listening on http://localhost:${config.port}`);
    console.log(`Issuer ${config.issuer}`);
    console.log(`Redirect URI ${config.redirectUri}`);
});
