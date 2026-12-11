// Instagram API with Unified Login (Facebook Login for Business configuration):
// connect / disconnect for dashboard users, plus the daily token check.
// Docs: developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login
// Never log tokens, codes or secrets.
const crypto = require('crypto');
const supabase = require('./supabase');

// ---------- config (fail fast) ----------

const REQUIRED_ENV = ['META_APP_ID', 'APP_SECRET', 'LOGIN_CONFIG_ID', 'OAUTH_REDIRECT_URI', 'STATE_SECRET', 'DASHBOARD_URL'];
const missing = REQUIRED_ENV.filter((k) => !process.env[k]);
if (missing.length) {
  throw new Error(`Missing required OAuth env vars: ${missing.join(', ')}`);
}

const {
  META_APP_ID,
  APP_SECRET,
  LOGIN_CONFIG_ID,
  OAUTH_REDIRECT_URI,
  STATE_SECRET,
  DASHBOARD_URL,
  GRAPH_VERSION = 'v24.0',
} = process.env;

let dashboardOrigin;
try {
  dashboardOrigin = new URL(DASHBOARD_URL).origin;
} catch {
  throw new Error('DASHBOARD_URL must be a full URL, e.g. https://your-dashboard.vercel.app');
}

const GRAPH = `https://graph.facebook.com/${GRAPH_VERSION}`;
const WEBHOOK_FIELDS = 'messages,comments';
const REQUIRED_SCOPES = ['instagram_basic', 'instagram_manage_messages', 'instagram_manage_comments'];
const STATE_TTL_MS = 10 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const RECONNECT_WINDOW_MS = 10 * DAY_MS;

// ---------- signed, single-use state ----------

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sign = (data) => crypto.createHmac('sha256', STATE_SECRET).update(data).digest('base64url');

function createState(userId) {
  const payload = b64url(
    JSON.stringify({ u: userId, n: crypto.randomBytes(16).toString('hex'), e: Date.now() + STATE_TTL_MS }),
  );
  return `${payload}.${sign(payload)}`;
}

const usedNonces = new Map(); // nonce -> expiry

function verifyState(state) {
  if (typeof state !== 'string' || !state.includes('.')) return null;
  const [payload, sig] = state.split('.');
  const a = Buffer.from(sig || '');
  const b = Buffer.from(sign(payload));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let data;
  try {
    data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!data || typeof data.u !== 'string' || typeof data.n !== 'string' || typeof data.e !== 'number') return null;
  if (Date.now() > data.e) return null;
  if (usedNonces.has(data.n)) return null;
  usedNonces.set(data.n, data.e);
  return data;
}

// ---------- middleware: CORS, rate limit, auth ----------

function cors(req, res, next) {
  const origin = req.get('origin');
  if (origin && origin === dashboardOrigin) {
    res.set('Access-Control-Allow-Origin', origin);
    res.set('Vary', 'Origin');
    res.set('Access-Control-Allow-Methods', 'POST, DELETE, OPTIONS');
    res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.set('Access-Control-Max-Age', '600');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(origin === dashboardOrigin ? 204 : 403);
  next();
}

const RATE_LIMIT = 10;
const RATE_WINDOW_MS = 60 * 1000;
const hits = new Map(); // ip -> { count, start }

function rateLimit(req, res, next) {
  if (req.method === 'OPTIONS') return next(); // CORS preflights don't count
  const ip = req.ip || 'unknown';
  const now = Date.now();
  const entry = hits.get(ip);
  if (!entry || now - entry.start >= RATE_WINDOW_MS) {
    hits.set(ip, { count: 1, start: now });
    return next();
  }
  entry.count += 1;
  if (entry.count > RATE_LIMIT) {
    res.set('Retry-After', String(Math.ceil((entry.start + RATE_WINDOW_MS - now) / 1000)));
    if (`${req.baseUrl}${req.path}` === '/oauth/callback') return redirectToDashboard(res, { error: 'rate_limited' });
    return res.status(429).json({ error: 'rate_limited' });
  }
  next();
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of hits) if (now - e.start >= RATE_WINDOW_MS) hits.delete(ip);
  for (const [n, exp] of usedNonces) if (now > exp) usedNonces.delete(n);
}, 5 * 60 * 1000).unref();

async function requireUser(req, res, next) {
  const match = (req.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ error: 'unauthorized' });
  const { data, error } = await supabase.auth.getUser(match[1]);
  if (error || !data || !data.user) return res.status(401).json({ error: 'unauthorized' });
  req.user = data.user;
  next();
}

function redirectToDashboard(res, params) {
  const url = new URL('/account', dashboardOrigin);
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  return res.redirect(303, url.toString());
}

// ---------- Graph API helpers (errors never include tokens) ----------

async function graph(url, options, label) {
  const r = await fetch(url, options);
  const data = await r.json().catch(() => ({}));
  if (!r.ok || data.error) {
    const e = data && data.error;
    throw new Error(`${label} failed: ${(e && e.message) || `HTTP ${r.status}`}`);
  }
  return data;
}

// GET /oauth/access_token (code exchange). Returns a Business Integration System User
// Access Token for Unified Login configurations.
async function exchangeCode(code) {
  const url = new URL(`${GRAPH}/oauth/access_token`);
  url.searchParams.set('client_id', META_APP_ID);
  url.searchParams.set('client_secret', APP_SECRET);
  url.searchParams.set('redirect_uri', OAUTH_REDIRECT_URI);
  url.searchParams.set('code', code);
  const data = await graph(url, {}, 'code exchange');
  if (!data.access_token) throw new Error('code exchange failed: no token returned');
  return { token: data.access_token, expiresIn: Number(data.expires_in) || 0 };
}

// GET /debug_token with an app access token: validity, expiry (0 = never) and granted scopes.
async function inspectToken(token) {
  const url = new URL(`${GRAPH}/debug_token`);
  url.searchParams.set('input_token', token);
  url.searchParams.set('access_token', `${META_APP_ID}|${APP_SECRET}`);
  const { data } = await graph(url, {}, 'token inspect');
  if (!data) throw new Error('token inspect failed: empty response');
  return {
    isValid: data.is_valid === true,
    expiresAt: Number(data.expires_at) > 0 ? new Date(Number(data.expires_at) * 1000).toISOString() : null,
    scopes: Array.isArray(data.scopes) ? data.scopes : null,
  };
}

// Only used if the configuration issues short-lived User access tokens instead of
// system-user tokens: GET /oauth/access_token?grant_type=fb_exchange_token (about 60 days).
async function longLivedUserToken(token) {
  const url = new URL(`${GRAPH}/oauth/access_token`);
  url.searchParams.set('grant_type', 'fb_exchange_token');
  url.searchParams.set('client_id', META_APP_ID);
  url.searchParams.set('client_secret', APP_SECRET);
  url.searchParams.set('fb_exchange_token', token);
  const data = await graph(url, {}, 'long-lived exchange');
  if (!data.access_token) throw new Error('long-lived exchange failed: no token returned');
  return data.access_token;
}

const auth = (token) => ({ headers: { Authorization: `Bearer ${token}` } });

async function fetchClientBusinessId(token) {
  const url = new URL(`${GRAPH}/me`);
  url.searchParams.set('fields', 'client_business_id');
  const data = await graph(url, auth(token), 'business lookup');
  return data.client_business_id ? String(data.client_business_id) : null;
}

// GET /me/assigned_instagram_accounts?fields=id,username
async function fetchInstagramAccounts(token) {
  const url = new URL(`${GRAPH}/me/assigned_instagram_accounts`);
  url.searchParams.set('fields', 'id,username');
  const data = await graph(url, auth(token), 'instagram account lookup');
  return (data.data || []).filter((a) => a && a.id).map((a) => ({ igUserId: String(a.id), username: a.username || null }));
}

// POST /{ig-account-id}/subscribed_apps?subscribed_fields=messages,comments
async function subscribeWebhooks(igUserId, token) {
  const url = new URL(`${GRAPH}/${igUserId}/subscribed_apps`);
  url.searchParams.set('subscribed_fields', WEBHOOK_FIELDS);
  await graph(url, { method: 'POST', ...auth(token) }, 'webhook subscribe');
}

async function unsubscribeWebhooks(igUserId, token) {
  const url = new URL(`${GRAPH}/${igUserId}/subscribed_apps`);
  await graph(url, { method: 'DELETE', ...auth(token) }, 'webhook unsubscribe');
}

const expiringSoon = (iso) => Boolean(iso) && new Date(iso).getTime() - Date.now() < RECONNECT_WINDOW_MS;

// ---------- routes ----------

function mountOAuth(app) {
  app.use('/oauth', rateLimit);
  app.use(['/oauth/start', '/oauth/disconnect'], cors);

  // 1) Dashboard asks for the Facebook Login for Business URL (Unified Login configuration).
  app.post('/oauth/start', requireUser, (req, res) => {
    const url = new URL('https://www.facebook.com/dialog/oauth');
    url.searchParams.set('client_id', META_APP_ID);
    url.searchParams.set('config_id', LOGIN_CONFIG_ID);
    url.searchParams.set('display', 'popup');
    url.searchParams.set('override_default_response_type', 'true');
    url.searchParams.set('redirect_uri', OAUTH_REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('state', createState(req.user.id));
    url.searchParams.set('prompt', 'login');
    res.json({ url: url.toString() });
  });

  // 2) Meta redirects the user back here.
  app.get('/oauth/callback', async (req, res) => {
    const state = verifyState(req.query.state);
    if (!state) return redirectToDashboard(res, { error: 'state' });
    if (req.query.error || req.query.error_code) return redirectToDashboard(res, { error: 'denied' });
    const code = typeof req.query.code === 'string' ? req.query.code.replace(/#_$/, '') : '';
    if (!code) return redirectToDashboard(res, { error: 'denied' });

    const userId = state.u;
    let step = 'exchange';
    try {
      let { token, expiresIn } = await exchangeCode(code);

      step = 'token';
      let info = await inspectToken(token);
      // A short-lived User token (config set to User access tokens) gets extended to ~60 days.
      // System-user tokens (the Unified Login default) need no exchange.
      if (expiresIn > 0 && expiresIn < 2 * DAY_MS / 1000) {
        token = await longLivedUserToken(token);
        info = await inspectToken(token);
      }
      if (!info.isValid) throw new Error('token inspect: token not valid');
      if (info.scopes && !REQUIRED_SCOPES.every((s) => info.scopes.includes(s))) {
        console.warn('OAuth connect refused: required permissions not granted');
        return redirectToDashboard(res, { error: 'permissions' });
      }

      step = 'profile';
      const igAccounts = await fetchInstagramAccounts(token);
      if (igAccounts.length === 0) return redirectToDashboard(res, { error: 'no_account' });
      const { igUserId, username } = igAccounts[0]; // connect only the first one
      const clientBusinessId = await fetchClientBusinessId(token).catch((e) => {
        console.warn('Client business lookup skipped:', e.message);
        return null;
      });

      step = 'save';
      const { data: existing, error: findErr } = await supabase
        .from('accounts')
        .select('id, owner_id')
        .eq('ig_user_id', igUserId)
        .maybeSingle();
      if (findErr) throw new Error(`account lookup failed: ${findErr.message}`);
      if (existing && existing.owner_id && existing.owner_id !== userId) {
        console.warn('OAuth connect refused: ig account already owned by another user');
        return redirectToDashboard(res, { error: 'owned' });
      }

      const { data: account, error: upErr } = await supabase
        .from('accounts')
        .upsert(
          {
            ig_user_id: igUserId,
            owner_id: userId,
            username,
            token_expires_at: info.expiresAt,
            needs_reconnect: expiringSoon(info.expiresAt),
          },
          { onConflict: 'ig_user_id' },
        )
        .select('id')
        .single();
      if (upErr) throw new Error(`account upsert failed: ${upErr.message}`);

      const { error: secErr } = await supabase.from('account_secrets').upsert(
        {
          account_id: account.id,
          access_token: token,
          provider: 'facebook',
          token_expires_at: info.expiresAt,
          token_refreshed_at: new Date().toISOString(),
          client_business_id: clientBusinessId,
          config_id: LOGIN_CONFIG_ID,
        },
        { onConflict: 'account_id' },
      );
      if (secErr) throw new Error(`secret upsert failed: ${secErr.message}`);

      step = 'subscribe';
      await subscribeWebhooks(igUserId, token);

      console.log('OAuth connect ok for account', account.id, '- instagram accounts granted:', igAccounts.length);
      const params = { connected: '1' };
      if (igAccounts.length > 1) params.note = 'multiple';
      return redirectToDashboard(res, params);
    } catch (err) {
      console.error('OAuth callback error at', step, '-', err.message);
      return redirectToDashboard(res, { error: step });
    }
  });

  // 3) Dashboard disconnects every Instagram account the user owns.
  app.delete('/oauth/disconnect', requireUser, async (req, res) => {
    try {
      const { data: accounts, error } = await supabase
        .from('accounts')
        .select('id, ig_user_id, account_secrets(access_token)')
        .eq('owner_id', req.user.id);
      if (error) throw new Error(`account lookup failed: ${error.message}`);
      if (!accounts || accounts.length === 0) return res.json({ ok: true, removed: 0 });

      // Best effort: stop webhooks before deleting.
      for (const a of accounts) {
        const s = Array.isArray(a.account_secrets) ? a.account_secrets[0] : a.account_secrets;
        if (s && s.access_token) {
          await unsubscribeWebhooks(a.ig_user_id, s.access_token).catch((e) =>
            console.warn('Webhook unsubscribe skipped:', e.message),
          );
        }
      }

      const ids = accounts.map((a) => a.id);
      const { error: secErr } = await supabase.from('account_secrets').delete().in('account_id', ids);
      if (secErr) throw new Error(`secret delete failed: ${secErr.message}`);
      // Rules and events cascade with the account.
      const { error: accErr } = await supabase.from('accounts').delete().in('id', ids).eq('owner_id', req.user.id);
      if (accErr) throw new Error(`account delete failed: ${accErr.message}`);

      console.log('OAuth disconnect ok, removed accounts:', ids.length);
      return res.json({ ok: true, removed: ids.length });
    } catch (err) {
      console.error('Disconnect error:', err.message);
      return res.status(500).json({ error: 'server' });
    }
  });
}

// ---------- daily token check ----------
// Unified Login system-user tokens default to never expiring and cannot be extended without the
// business_management permission (system_user_access_tokens API). So instead of refreshing, this
// job inspects each token and flags the account "Reconnect needed" when the token is invalid or
// expires within 10 days. The user then reconnects from the dashboard.

async function checkTokens() {
  const { data, error } = await supabase
    .from('account_secrets')
    .select('account_id, access_token')
    .eq('provider', 'facebook');
  if (error) {
    console.error('Token check query failed:', error.message);
    return;
  }

  let ok = 0;
  let flagged = 0;
  let failed = 0;
  for (const row of data || []) {
    try {
      const info = await inspectToken(row.access_token);
      const needsReconnect = !info.isValid || expiringSoon(info.expiresAt);
      const { error: e1 } = await supabase
        .from('account_secrets')
        .update({ token_expires_at: info.expiresAt })
        .eq('account_id', row.account_id);
      if (e1) throw new Error(e1.message);
      const { error: e2 } = await supabase
        .from('accounts')
        .update({ token_expires_at: info.expiresAt, needs_reconnect: needsReconnect })
        .eq('id', row.account_id);
      if (e2) throw new Error(e2.message);
      if (needsReconnect) flagged += 1;
      else ok += 1;
    } catch {
      failed += 1;
    }
  }
  console.log(`Token check: ${ok} ok, ${flagged} need reconnect, ${failed} failed`);
}

function startTokenRefreshJob() {
  const run = () => checkTokens().catch((e) => console.error('Token check job error:', e.message));
  setTimeout(run, 60 * 1000).unref(); // shortly after boot
  setInterval(run, DAY_MS).unref();
}

module.exports = { mountOAuth, startTokenRefreshJob };
