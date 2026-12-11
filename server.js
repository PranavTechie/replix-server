// Rejoinder - Instagram webhook server. Reply rules live in Supabase.
const fs = require('fs');
const express = require('express');
const crypto = require('crypto');

// Load .env for local runs (on Render/Vercel the vars come from the dashboard).
if (typeof process.loadEnvFile === 'function' && fs.existsSync('.env')) process.loadEnvFile('.env');

const supabase = require('./supabase');
const { mountOAuth, startTokenRefreshJob } = require('./oauth');

const {
  VERIFY_TOKEN,
  APP_SECRET,
  IG_APP_SECRET,
  GRAPH_VERSION = 'v24.0',
  PORT = 3000,
} = process.env;

const app = express();
app.set('trust proxy', 1); // Render/Vercel sit behind one proxy; needed for per-IP rate limiting

// Keep the raw body so we can verify Meta's signature.
app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }));

app.get('/', (_req, res) => res.send('Rejoinder server is running'));

// 1) Meta calls this once to verify your webhook.
app.get('/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];
  if (mode === 'subscribe' && token === VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Webhooks may be signed with the Meta app secret (APP_SECRET) or, for Instagram Login apps,
// the Instagram app secret (IG_APP_SECRET). Accept either one that is configured.
function validSignature(req) {
  const secrets = [APP_SECRET, IG_APP_SECRET].filter(Boolean);
  if (secrets.length === 0) return true; // skip only if you did not set a secret
  const header = req.get('x-hub-signature-256');
  if (!header) return false;
  const a = Buffer.from(header);
  return secrets.some((secret) => {
    const b = Buffer.from('sha256=' + crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex'));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

// Returns null on success, or an error string on failure.
// Instagram Login tokens (provider 'instagram') only work on graph.instagram.com;
// Facebook Login tokens (provider 'facebook', the original setup) use graph.facebook.com.
async function sendMessage(account, recipient, text) {
  const host = account.provider === 'instagram' ? 'graph.instagram.com' : 'graph.facebook.com';
  const url = `https://${host}/${GRAPH_VERSION}/${account.ig_user_id}/messages`;
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${account.access_token}` },
      body: JSON.stringify({ recipient, message: { text } }),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) return `HTTP ${r.status}: ${JSON.stringify(data.error || data)}`;
    return null;
  } catch (err) {
    return String(err && err.message ? err.message : err);
  }
}

// Tokens live in account_secrets (service role only), not on accounts.
async function getAccount(igUserId) {
  const { data, error } = await supabase
    .from('accounts')
    .select('id, ig_user_id, account_secrets(access_token, provider)')
    .eq('ig_user_id', igUserId)
    .maybeSingle();
  if (error) throw new Error(`account lookup failed: ${error.message}`);
  if (!data) return null;
  const secret = Array.isArray(data.account_secrets) ? data.account_secrets[0] : data.account_secrets;
  return {
    id: data.id,
    ig_user_id: data.ig_user_id,
    access_token: secret ? secret.access_token : null,
    provider: secret ? secret.provider : null,
  };
}

async function getActiveRules(accountId, triggerType) {
  const { data, error } = await supabase
    .from('rules')
    .select('id, match_type, keyword, reply_text, post_id')
    .eq('account_id', accountId)
    .eq('trigger_type', triggerType)
    .eq('is_active', true)
    .order('created_at', { ascending: true });
  if (error) throw new Error(`rules lookup failed: ${error.message}`);
  return data || [];
}

function findRule(rules, text, postId) {
  const t = text.trim().toLowerCase();
  return rules.find((r) => {
    if (r.post_id && r.post_id !== postId) return false;
    const k = r.keyword.trim().toLowerCase();
    if (!k) return false;
    return r.match_type === 'exact' ? t === k : t.includes(k);
  });
}

// Claim the event before sending. The unique external_id makes Meta's
// redeliveries (and the one-private-reply-per-comment limit) safe.
// Returns the event id, or null if this external_id was already handled.
async function claimEvent(row) {
  const { data, error } = await supabase.from('events').insert(row).select('id').single();
  if (error) {
    if (error.code === '23505') return null; // duplicate
    throw new Error(`event insert failed: ${error.message}`);
  }
  return data.id;
}

async function finishEvent(eventId, sendError) {
  const { error } = await supabase
    .from('events')
    .update({ status: sendError ? 'failed' : 'sent', error: sendError })
    .eq('id', eventId);
  if (error) console.error('Event update failed:', eventId, error.message);
}

// Shared flow for DMs and comments.
async function handleIncoming({ igUserId, triggerType, externalId, text, postId, recipient }) {
  const account = await getAccount(igUserId);
  if (!account) {
    console.log('No account for ig_user_id', igUserId, '- ignoring', triggerType);
    return;
  }

  const rule = findRule(await getActiveRules(account.id, triggerType), text, postId);

  const eventId = await claimEvent({
    account_id: account.id,
    event_type: triggerType,
    external_id: externalId,
    rule_id: rule ? rule.id : null,
    status: rule ? null : 'skipped', // null = in flight until the send finishes
  });
  if (!eventId) {
    console.log('Duplicate', triggerType, externalId, '- already handled');
    return;
  }
  if (!rule) return;

  const sendError = await sendMessage(account, recipient, rule.reply_text);
  if (sendError) console.error('Send failed for', triggerType, externalId, ':', sendError);
  else console.log('Replied to', triggerType, externalId, 'via rule', rule.id);
  await finishEvent(eventId, sendError);
}

// Instagram connect / disconnect for dashboard users.
mountOAuth(app);

// 2) Meta sends DMs and comments here.
app.post('/webhook', (req, res) => {
  if (!validSignature(req)) return res.sendStatus(403);
  res.sendStatus(200); // answer fast, then work

  const body = req.body;
  if (!body || !Array.isArray(body.entry)) return;

  for (const entry of body.entry) {
    // Direct messages
    for (const m of entry.messaging || []) {
      const msg = m.message;
      const senderId = m.sender && m.sender.id;
      const ourId = (m.recipient && m.recipient.id) || entry.id;
      if (!msg || msg.is_echo || !msg.text || !msg.mid || !senderId) continue;
      if (senderId === ourId || senderId === entry.id) continue; // our own messages
      console.log('DM received', msg.mid); // never log message text or sender ids
      handleIncoming({
        igUserId: ourId,
        triggerType: 'dm',
        externalId: msg.mid,
        text: msg.text,
        postId: null,
        recipient: { id: senderId },
      }).catch((err) => console.error('DM handling error:', err.message));
    }

    // Comments (comment -> private reply DM)
    for (const c of entry.changes || []) {
      if (c.field !== 'comments' || !c.value) continue;
      const { id: commentId, text, from, media } = c.value;
      if (!commentId || !text) continue;
      if (from && from.id === entry.id) continue; // our own comments
      console.log('Comment received', commentId); // never log comment text
      handleIncoming({
        igUserId: entry.id,
        triggerType: 'comment',
        externalId: commentId,
        text,
        postId: media && media.id,
        recipient: { comment_id: commentId },
      }).catch((err) => console.error('Comment handling error:', err.message));
    }
  }
});

app.listen(PORT, async () => {
  console.log('Rejoinder server listening on', PORT);
  startTokenRefreshJob();
  const { count, error } = await supabase
    .from('rules')
    .select('id', { count: 'exact', head: true })
    .eq('is_active', true);
  if (error) console.error('Supabase check failed:', error.message);
  else console.log('Supabase connected, active rules:', count);
});
