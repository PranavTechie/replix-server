// Instagram Login OAuth (connect / disconnect) and the daily token refresh job.
// Never log tokens, codes or the state secret.
const crypto = require('crypto');
const supabase = require('./supabase');

const {
  IG_APP_ID,
  IG_APP_SECRET,
  OAUTH_REDIRECT_URI,
  STATE_SECRET,
  DASHBOARD_URL,
  GRAPH_VERSION = 'v24.0',
} = process.env;

const SCOPES = [
  'instagram_business_basic',
  'instagram_business_manage_messages',
  'instagram_business_manage_comments',
].join(',');

const STATE_TTL_MS = 10 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

const dashboardOrigin = (() => {
  try {
    return DASHBOARD_URL ? new URL(DASHBOARD_URL).origin : null;
  } catch {
    return null;
  }
})();

function oauthConfigured() {
  return Boolean(IG_APP_ID && IG_APP_SECRET && OAUTH_REDIRECT_URI && STATE_SECRET && dashboardOrigin);
}

// ---------- signed state ----------

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sign = (data) => crypto.createHmac('sha256', STATE_SECRET).update(data).digest('base64url');

function createState(userId) {
  const payload = b64url(
    JSON.stringify({ u: userId, n: crypto.randomBytes(16).toString('hex'), e: Date.now() + STATE_TTL_MS }),
  );
  return `${payload}.${sign(payload)}`;
}

// Nonces already used, kept until their state would have expired anyway.
const usedNonces = new Map();

function verifyState(state) {
  if (typeof state !== 'string' || !state.includes('.')) return null;
  const [payload, sig] = state.split('.');
  const expected = sign(payload);
  const a = Buffer.from(sig || '');
  const b = Buffer.from(expected);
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
    const isCallback = `${req.baseUrl}${req.path}` === '/oauth/callback';
    if (isCallback && dashboardOrigin) return redirectToDashboard(res, { error: 'rate_limited' });
    return res.status(429).json({ error: 'rate_limited' });
  }
  next();
}

// Periodic cleanup of in-memory maps.
setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of hits) if (now - e.start >= RATE_WINDOW_MS) hits.delete(ip);
  for (const [n, exp] of usedNonces) if (now > exp) usedNonces.delete(n);
}, 5 * 60 * 1000).unref();

function requireConfigured(req, res, next) {
  if (oauthConfigured()) return next();
  console.error('OAuth not configured: set IG_APP_ID, IG_APP_SECRET, OAUTH_REDIRECT_URI, STATE_SECRET, DASHBOARD_URL');
  if (req.path === '/oauth/callback') return res.status(503).send('Instagram connect is not configured.');
  return res.status(503).json({ error: 'not_configured' });
}

async function requireUser(req, res, next) {
  const header = req.get('authorization') || '';
  const match = header.match(/^Bearer\s+(.+)$/i);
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

// ---------- Instagram API helpers (errors never include tokens) ----------

async function igFetch(url, options, label) {
  const r = await fetch(url, options);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const msg = (data && (data.error_message || (data.error && data.error.message))) || `HTTP ${r.status}`;
    throw new Error(`${label} failed: ${msg}`);
  }
  return data;
}

async function exchangeCode(code) {
  const body = new URLSearchParams({
    client_id: IG_APP_ID,
    client_secret: IG_APP_SECRET,
    grant_type: 'authorization_code',
    redirect_uri: OAUTH_REDIRECT_URI,
    code,
  });
  const data = await igFetch('https://api.instagram.com/oauth/access_token', { method: 'POST', body }, 'code exchange');
  const row = Array.isArray(data.data) ? data.data[0] : data;
  if (!row || !row.access_token) throw new Error('code exchange failed: no token returned');
  return row.access_token;
}

async function longLivedToken(shortToken) {
  const url = new URL('https://graph.instagram.com/access_token');
  url.searchParams.set('grant_type', 'ig_exchange_token');
  url.searchParams.set('client_secret', IG_APP_SECRET);
  url.searchParams.set('access_token', shortToken);
  const data = await igFetch(url, {}, 'long-lived exchange');
  if (!data.access_token) throw new Error('long-lived exchange failed: no token returned');
  return { token: data.access_token, expiresAt: expiryFrom(data.expires_in) };
}

async function refreshToken(token) {
  const url = new URL('https://graph.instagram.com/refresh_access_token');
  url.searchParams.set('grant_type', 'ig_refresh_token');
  url.searchParams.set('access_token', token);
  const data = await igFetch(url, {}, 'token refresh');
  if (!data.access_token) throw new Error('token refresh failed: no token returned');
  return { token: data.access_token, expiresAt: expiryFrom(data.expires_in) };
}

function expiryFrom(expiresIn) {
  const secs = Number(expiresIn) > 0 ? Number(expiresIn) : 60 * DAY_MS / 1000;
  return new Date(Date.now() + secs * 1000).toISOString();
}

async function fetchProfile(token) {
  const url = new URL(`https://graph.instagram.com/${GRAPH_VERSION}/me`);
  url.searchParams.set('fields', 'user_id,username');
  const data = await igFetch(url, { headers: { Authorization: `Bearer ${token}` } }, 'profile lookup');
  if (!data.user_id) throw new Error('profile lookup failed: no user_id');
  return { igUserId: String(data.user_id), username: data.username || null };
}

async function subscribeWebhooks(igUserId, token) {
  const url = new URL(`https://graph.instagram.com/${GRAPH_VERSION}/${igUserId}/subscribed_apps`);
  url.searchParams.set('subscribed_fields', 'messages,comments');
  await igFetch(url, { method: 'POST', headers: { Authorization: `Bearer ${token}` } }, 'webhook subscribe');
}

async function unsubscribeWebhooks(igUserId, token) {
  const url = new URL(`https://graph.instagram.com/${GRAPH_VERSION}/${igUserId}/subscribed_apps`);
  await igFetch(url, { method: 'DELETE', headers: { Authorization: `Bearer ${token}` } }, 'webhook unsubscribe');
}

// ---------- routes ----------

function mountOAuth(app) {
  app.use('/oauth', rateLimit);
  app.use(['/oauth/start', '/oauth/disconnect'], cors);

  // 1) Dashboard asks for the Instagram authorize URL.
  app.post('/oauth/start', requireConfigured, requireUser, (req, res) => {
    const url = new URL('https://www.instagram.com/oauth/authorize');
    url.searchParams.set('client_id', IG_APP_ID);
    url.searchParams.set('redirect_uri', OAUTH_REDIRECT_URI);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', SCOPES);
    url.searchParams.set('state', createState(req.user.id));
    res.json({ url: url.toString() });
  });

  // 2) Instagram redirects the user back here.
  app.get('/oauth/callback', requireConfigured, async (req, res) => {
    const state = verifyState(req.query.state);
    if (!state) return redirectToDashboard(res, { error: 'state' });
    if (req.query.error) return redirectToDashboard(res, { error: 'denied' });
    const code = typeof req.query.code === 'string' ? req.query.code.replace(/#_$/, '') : '';
    if (!code) return redirectToDashboard(res, { error: 'denied' });

    const userId = state.u;
    let step = 'exchange';
    try {
      const shortToken = await exchangeCode(code);
      const { token, expiresAt } = await longLivedToken(shortToken);

      step = 'profile';
      const { igUserId, username } = await fetchProfile(token);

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
          { ig_user_id: igUserId, owner_id: userId, username, token_expires_at: expiresAt },
          { onConflict: 'ig_user_id' },
        )
        .select('id')
        .single();
      if (upErr) throw new Error(`account upsert failed: ${upErr.message}`);

      const { error: secErr } = await supabase.from('account_secrets').upsert(
        {
          account_id: account.id,
          access_token: token,
          provider: 'instagram',
          token_expires_at: expiresAt,
          token_refreshed_at: new Date().toISOString(),
        },
        { onConflict: 'account_id' },
      );
      if (secErr) throw new Error(`secret upsert failed: ${secErr.message}`);

      step = 'subscribe';
      await subscribeWebhooks(igUserId, token);

      console.log('OAuth connect ok for account', account.id);
      return redirectToDashboard(res, { connected: '1' });
    } catch (err) {
      console.error('OAuth callback error at', step, '-', err.message);
      return redirectToDashboard(res, { error: step });
    }
  });

  // 3) Dashboard disconnects every Instagram account the user owns.
  app.delete('/oauth/disconnect', requireConfigured, requireUser, async (req, res) => {
    try {
      const { data: accounts, error } = await supabase
        .from('accounts')
        .select('id, ig_user_id, account_secrets(access_token, provider)')
        .eq('owner_id', req.user.id);
      if (error) throw new Error(`account lookup failed: ${error.message}`);
      if (!accounts || accounts.length === 0) return res.json({ ok: true, removed: 0 });

      // Best effort: stop webhooks for Instagram-Login tokens before deleting.
      for (const a of accounts) {
        const s = Array.isArray(a.account_secrets) ? a.account_secrets[0] : a.account_secrets;
        if (s && s.provider === 'instagram') {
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

// ---------- daily token refresh ----------

async function refreshExpiringTokens() {
  if (!IG_APP_ID) return; // OAuth not set up, nothing to refresh
  const now = Date.now();
  const { data, error } = await supabase
    .from('account_secrets')
    .select('account_id, access_token')
    .eq('provider', 'instagram')
    .lt('token_refreshed_at', new Date(now - DAY_MS).toISOString())
    .lt('token_expires_at', new Date(now + 10 * DAY_MS).toISOString())
    .gt('token_expires_at', new Date(now).toISOString());
  if (error) {
    console.error('Token refresh query failed:', error.message);
    return;
  }

  let ok = 0;
  let failed = 0;
  for (const row of data || []) {
    try {
      const { token, expiresAt } = await refreshToken(row.access_token);
      const { error: e1 } = await supabase
        .from('account_secrets')
        .update({ access_token: token, token_expires_at: expiresAt, token_refreshed_at: new Date().toISOString() })
        .eq('account_id', row.account_id);
      if (e1) throw new Error(e1.message);
      const { error: e2 } = await supabase
        .from('accounts')
        .update({ token_expires_at: expiresAt })
        .eq('id', row.account_id);
      if (e2) throw new Error(e2.message);
      ok += 1;
    } catch {
      failed += 1;
    }
  }
  console.log(`Token refresh: ${ok} refreshed, ${failed} failed, ${(data || []).length} due`);
}

function startTokenRefreshJob() {
  const run = () => refreshExpiringTokens().catch((e) => console.error('Token refresh job error:', e.message));
  setTimeout(run, 60 * 1000).unref(); // shortly after boot
  setInterval(run, DAY_MS).unref();
}

module.exports = { mountOAuth, startTokenRefreshJob };
