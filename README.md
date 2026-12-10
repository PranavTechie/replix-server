# Replix server (test)

1. Set env vars (see .env.example).
2. `npm install` then `npm start`.
3. Deploy (Render: New > Web Service, build `npm install`, start `npm start`).
4. In Meta > Use cases > Instagram > Step 3 Webhooks:
   - Callback URL: https://YOUR-APP.onrender.com/webhook
   - Verify token: same as VERIFY_TOKEN
   - Subscribe to: messages, comments
5. Test: from ANOTHER Instagram account, DM "hi" to the connected account.
