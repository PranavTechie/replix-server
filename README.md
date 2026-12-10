# Replix server (test)

Instagram webhook that auto-replies to DMs and comments using rules stored in Supabase.

1. Set env vars (see .env.example). Locally, `npm start` loads `.env` automatically.
   - `VERIFY_TOKEN`, `APP_SECRET`, `GRAPH_VERSION`: Meta webhook settings.
   - `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`: server-only Supabase access (bypasses RLS; never expose it).
   - `IG_USER_ID`, `IG_ACCESS_TOKEN`: only used to seed the `accounts` row; the server reads each
     account's token from Supabase.
2. `npm install` then `npm start`. On boot it logs the number of active rules it can read.
3. Deploy (Render: New > Web Service, build `npm install`, start `npm start`).
4. In Meta > Use cases > Instagram > Step 3 Webhooks:
   - Callback URL: https://YOUR-APP.onrender.com/webhook
   - Verify token: same as VERIFY_TOKEN
   - Subscribe to: messages, comments
5. Test: from ANOTHER Instagram account, DM "hi" or comment "link" on a post.

## Data (Supabase)

- `accounts`: one row per connected Instagram account (`ig_user_id`, `access_token`).
- `rules`: per account, `trigger_type` (`dm`/`comment`), `match_type` (`exact`/`contains`,
  case-insensitive), `keyword`, `reply_text`, optional `post_id` (comments only; null = all posts),
  `is_active`.
- `events`: one row per incoming DM/comment, keyed by unique `external_id` (message mid or comment id).
  The row is inserted before replying, so webhook redeliveries are skipped. `status` is `sent`,
  `failed` (with `error`) or `skipped` (no rule matched).

All tables have RLS on with no policies; only the service role can read or write them.
