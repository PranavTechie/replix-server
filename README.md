# Rejoinder server (test)

Instagram webhook that auto-replies to DMs and comments using rules stored in Supabase.

1. Set env vars (see .env.example). Locally, `npm start` loads `.env` automatically.
   - `VERIFY_TOKEN`, `GRAPH_VERSION`: Meta webhook settings.
   - `APP_SECRET`: Meta app secret (webhook signatures and the OAuth code exchange).
   - `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`: server-only Supabase access (bypasses RLS; never expose it).
   - `IG_USER_ID`, `IG_ACCESS_TOKEN`: only used to seed the `accounts` and `account_secrets` rows;
     the server reads each account's token from `account_secrets` in Supabase.
   - `META_APP_ID`: Meta app ID.
   - `LOGIN_CONFIG_ID`: the Unified Login configuration ID (`config_id`).
   - `OAUTH_REDIRECT_URI`: `https://YOUR-APP.onrender.com/oauth/callback`, saved as the configuration's Redirect URL.
   - `STATE_SECRET`: long random string that signs the OAuth state.
   - `DASHBOARD_URL`: dashboard origin (CORS allow-list and post-connect redirect).
   - The server exits at startup with a list of any missing OAuth variable
     (`META_APP_ID`, `APP_SECRET`, `LOGIN_CONFIG_ID`, `OAUTH_REDIRECT_URI`, `STATE_SECRET`, `DASHBOARD_URL`).
2. `npm install` then `npm start`. On boot it logs the number of active rules it can read.
3. Deploy (Render: New > Web Service, build `npm install`, start `npm start`).
4. In Meta > Use cases > Instagram > Step 3 Webhooks:
   - Callback URL: https://YOUR-APP.onrender.com/webhook
   - Verify token: same as VERIFY_TOKEN
   - Subscribe to: messages, comments
5. Test: from ANOTHER Instagram account, DM "hi" or comment "link" on a post.

## Instagram connect (OAuth, Unified Login)

Uses the Instagram API with Unified Login (a Facebook Login for Business configuration). All OAuth
work happens here; the dashboard never sees tokens or the service role key.

- `POST /oauth/start` (Bearer = Supabase user access token, CORS: `DASHBOARD_URL` only) returns
  `{ url }` for `https://www.facebook.com/dialog/oauth` with `client_id=META_APP_ID`,
  `config_id=LOGIN_CONFIG_ID`, `redirect_uri`, `response_type=code`, `display=popup`,
  `override_default_response_type=true`, `prompt=login` and a signed state (HMAC-SHA256, user id +
  nonce + 10 min expiry, single use). Permissions come from the configuration.
- `GET /oauth/callback`:
  1. verifies the state;
  2. exchanges the code at `graph.facebook.com/{GRAPH_VERSION}/oauth/access_token` (Business
     Integration System User token);
  3. inspects it with `/debug_token` (validity, expiry, granted scopes). Only a short-lived User
     token is extended with `fb_exchange_token`;
  4. reads `/me/assigned_instagram_accounts?fields=id,username` and connects the first account
     (`&note=multiple` if more were granted);
  5. stores `client_business_id` from `/me`;
  6. upserts `accounts` (refused if another user owns that Instagram account) and `account_secrets`
     (`provider='facebook'`, expiry, `config_id`);
  7. subscribes `POST /{ig-account-id}/subscribed_apps?subscribed_fields=messages,comments`;
  8. redirects to `DASHBOARD_URL/account?connected=1` or `?error=<code>` (`state`, `denied`,
     `exchange`, `token`, `permissions`, `profile`, `no_account`, `save`, `owned`, `subscribe`,
     `rate_limited`).
- `DELETE /oauth/disconnect` (same auth/CORS): unsubscribes webhooks (best effort) and deletes the
  user's `account_secrets` and `accounts` rows (rules and events cascade).
- `/oauth/*` is rate limited in memory to 10 requests/min per IP.
- Daily token check: Unified Login system-user tokens default to never expiring and can't be
  extended without `business_management`. So each `provider='facebook'` token is inspected with
  `/debug_token`. If it is invalid or expires within 10 days, `accounts.needs_reconnect` is set and the
  dashboard shows "Reconnect needed". Only counts are logged.

Replies are sent via `graph.facebook.com` for `provider='facebook'` tokens. Webhook signatures are
verified with `APP_SECRET`.

## Data (Supabase)

- `accounts`: one row per connected Instagram account (`ig_user_id`, `username`, `owner_id` =
  the dashboard user (auth.users) who owns it).
- `account_secrets`: `account_id` -> `access_token`, `provider` (`facebook`/`instagram`),
  `token_expires_at`, `token_refreshed_at`, `client_business_id`, `config_id`. RLS on, no policies,
  service role only; the dashboard can never read it. `accounts.token_expires_at` and
  `accounts.needs_reconnect` (not secret) let the dashboard show "Reconnect needed".
- `rules`: per account, `trigger_type` (`dm`/`comment`), `match_type` (`exact`/`contains`,
  case-insensitive), `keyword`, `reply_text`, optional `post_id` (comments only; null = all posts),
  `is_active`.
- `events`: one row per incoming DM/comment, keyed by unique `external_id` (message mid or comment id).
  The row is inserted before replying, so webhook redeliveries are skipped. `status` is `sent`,
  `failed` (with `error`) or `skipped` (no rule matched).

RLS is on for every table. The server uses the service role and bypasses it. Dashboard users
(role `authenticated`) can read their own `accounts` and `events` and manage their own `rules`,
based on `accounts.owner_id = auth.uid()`. `anon` has no access to any table.
