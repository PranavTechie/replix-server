# Rejoinder server (test)

Instagram webhook that auto-replies to DMs and comments using rules stored in Supabase.

1. Set env vars (see .env.example). Locally, `npm start` loads `.env` automatically.
   - `VERIFY_TOKEN`, `APP_SECRET`, `GRAPH_VERSION`: Meta webhook settings.
   - `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`: server-only Supabase access (bypasses RLS; never expose it).
   - `IG_USER_ID`, `IG_ACCESS_TOKEN`: only used to seed the `accounts` and `account_secrets` rows;
     the server reads each account's token from `account_secrets` in Supabase.
   - `IG_APP_ID`, `IG_APP_SECRET`: Instagram app credentials (Instagram > API setup with Instagram login).
   - `OAUTH_REDIRECT_URI`: `https://YOUR-APP.onrender.com/oauth/callback`, registered in Business login settings.
   - `STATE_SECRET`: long random string that signs the OAuth state.
   - `DASHBOARD_URL`: dashboard origin (CORS allow-list and post-connect redirect).
2. `npm install` then `npm start`. On boot it logs the number of active rules it can read.
3. Deploy (Render: New > Web Service, build `npm install`, start `npm start`).
4. In Meta > Use cases > Instagram > Step 3 Webhooks:
   - Callback URL: https://YOUR-APP.onrender.com/webhook
   - Verify token: same as VERIFY_TOKEN
   - Subscribe to: messages, comments
5. Test: from ANOTHER Instagram account, DM "hi" or comment "link" on a post.

## Instagram connect (OAuth)

All OAuth work happens here; the dashboard never sees tokens or the service role key.

- `POST /oauth/start` (Bearer = Supabase user access token, CORS: `DASHBOARD_URL` only) returns
  `{ url }` for `https://www.instagram.com/oauth/authorize` with scopes `instagram_business_basic`,
  `instagram_business_manage_messages`, `instagram_business_manage_comments` and a signed state
  (HMAC-SHA256, user id + nonce + 10 min expiry, single use).
- `GET /oauth/callback`: verifies the state, exchanges the code for a long-lived token, reads
  `user_id`/`username`, upserts `accounts` (refuses if another user owns that Instagram account) and
  `account_secrets`, subscribes webhooks (`messages,comments`), then redirects to
  `DASHBOARD_URL/account?connected=1` or `?error=<code>` (`state`, `denied`, `exchange`, `profile`,
  `save`, `owned`, `subscribe`, `rate_limited`).
- `DELETE /oauth/disconnect` (same auth/CORS): unsubscribes webhooks (best effort) and deletes the
  user's `account_secrets` and `accounts` rows (rules and events cascade).
- `/oauth/*` is rate limited in memory to 10 requests/min per IP.
- Daily job: Instagram-Login tokens older than 24h that expire within 10 days are refreshed; only
  counts are logged.

Tokens from Instagram Login (`provider = 'instagram'`) are sent via `graph.instagram.com`; the
original Facebook-Login token (`provider = 'facebook'`) keeps using `graph.facebook.com`. Webhook
signatures are accepted from either `APP_SECRET` or `IG_APP_SECRET`.

## Data (Supabase)

- `accounts`: one row per connected Instagram account (`ig_user_id`, `username`, `owner_id` =
  the dashboard user (auth.users) who owns it).
- `account_secrets`: `account_id` -> `access_token`, `provider` (`facebook`/`instagram`),
  `token_expires_at`, `token_refreshed_at`. RLS on, no policies, service role only; the dashboard can
  never read it. `accounts.token_expires_at` mirrors the expiry (not secret) so the dashboard can show
  "Reconnect needed".
- `rules`: per account, `trigger_type` (`dm`/`comment`), `match_type` (`exact`/`contains`,
  case-insensitive), `keyword`, `reply_text`, optional `post_id` (comments only; null = all posts),
  `is_active`.
- `events`: one row per incoming DM/comment, keyed by unique `external_id` (message mid or comment id).
  The row is inserted before replying, so webhook redeliveries are skipped. `status` is `sent`,
  `failed` (with `error`) or `skipped` (no rule matched).

RLS is on for every table. The server uses the service role and bypasses it. Dashboard users
(role `authenticated`) can read their own `accounts` and `events` and manage their own `rules`,
based on `accounts.owner_id = auth.uid()`. `anon` has no access to any table.
