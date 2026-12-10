// Replix - minimal Instagram webhook server (test account only)
const express = require('express');
const crypto = require('crypto');

const {
  VERIFY_TOKEN,
  IG_ACCESS_TOKEN,
  IG_USER_ID,
  APP_SECRET,
  GRAPH_VERSION = 'v24.0',
  PORT = 3000,
} = process.env;

const app = express();

// Keep the raw body so we can verify Meta's signature.
app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }));

app.get('/', (_req, res) => res.send('Replix server is running'));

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

function validSignature(req) {
  if (!APP_SECRET) return true; // skip only if you did not set a secret
  const header = req.get('x-hub-signature-256');
  if (!header) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', APP_SECRET).update(req.rawBody).digest('hex');
  const a = Buffer.from(header);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function sendMessage(recipient, text) {
  const url = `https://graph.facebook.com/${GRAPH_VERSION}/${IG_USER_ID}/messages`;
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${IG_ACCESS_TOKEN}` },
    body: JSON.stringify({ recipient, message: { text } }),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) console.error('Send failed:', r.status, JSON.stringify(data));
  else console.log('Sent:', JSON.stringify(data));
}

// 2) Meta sends DMs and comments here.
app.post('/webhook', (req, res) => {
  if (!validSignature(req)) return res.sendStatus(403);
  res.sendStatus(200); // answer fast, then work

  const body = req.body;
  if (!body || !Array.isArray(body.entry)) return;

  for (const entry of body.entry) {
    // Direct messages
    for (const m of entry.messaging || []) {
      const senderId = m.sender && m.sender.id;
      const text = m.message && m.message.text;
      if (!senderId || !text || (m.message && m.message.is_echo)) continue;
      if (senderId === IG_USER_ID) continue; // ignore our own messages
      console.log('DM from', senderId, ':', text);
      if (/^\s*hi\s*$/i.test(text)) {
        sendMessage({ id: senderId }, 'Hi! This is an auto-reply from Replix.').catch(console.error);
      }
    }
    // Comments (comment -> private DM)
    for (const c of entry.changes || []) {
      if (c.field !== 'comments' || !c.value) continue;
      const { id: commentId, text, from } = c.value;
      if (from && from.id === IG_USER_ID) continue; // ignore our own comments
      console.log('Comment', commentId, ':', text);
      if (text && /link/i.test(text)) {
        sendMessage({ comment_id: commentId }, 'Thanks for your comment! Here is the info you asked for.').catch(console.error);
      }
    }
  }
});

app.listen(PORT, () => console.log('Replix server listening on', PORT));
