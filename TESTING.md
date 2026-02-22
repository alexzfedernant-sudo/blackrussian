Local test & debug guide

Overview
- Server: Node.js + Express (entry: `server.js`).
- Client static files: `client/black_trade/*`.
- Chat uses JWT auth + Server-Sent Events (SSE) at `/api/chat/stream` and `/api/admin/chat/stream`.
- Uploaded chat images are saved to `/uploads/chat` and served at `/uploads/chat/<file>`.

Quick start
1. Install Node (v16+ recommended).
2. From project root run:

```powershell
node server.js
```

3. Open the app in your browser:
- User UI: http://localhost:3000/black_trade/roulette.html
- Admin UI: http://localhost:3000/black_trade/admin.html

Health checks (fast)
- Server root:
  - Visit: http://localhost:3000/  (should redirect to `/black_trade/index.html`).
- SSE debug endpoint (no auth):
  - GET http://localhost:3000/api/chat/stream-test — returns a few `data:` events.

Authentication
- Sign up on `/black_trade/register.html` and then login.
- After login a JWT is saved to `localStorage` as `auth_token` and used by the chat window.

Chat (user)
1. On any page click the top toolbar button labeled "Чат поддержки" — this opens a persistent chat window `chat-window.html`.
2. The chat window:
   - Fetches message history (`GET /api/chat/messages`).
   - Opens SSE to `/api/chat/stream?token=<jwt>` to receive realtime messages.
   - Send messages via `POST /api/chat/send` (JSON body: `{ message: "..." }`).
   - Upload images via the 📷 button — the client posts base64 to `POST /api/chat/upload` (server saves under `/uploads/chat/` and inserts a message with the image URL).

Chat (admin)
1. Login as an admin (account with email in `ADMIN_EMAILS` env).
2. Open `/black_trade/admin.html`.
3. The admin panel loads recent conversations from `GET /api/admin/chat/list`, shows unread badges, and subscribes to `/api/admin/chat/stream?token=<jwt>`.
4. Click a user in the left list to load history (`GET /api/admin/chat/:userId/messages`) and send replies via `POST /api/admin/chat/:userId/send`.

Verification checklist
- [ ] Server starts without port conflicts (port 3000). If port is in use, close the process using it:

```powershell
netstat -ano | findstr :3000
taskkill /PID <pid> /F
```

- [ ] User can open chat window and see message history.
- [ ] User message appears instantly in admin panel (unread badge increments).
- [ ] Admin reply appears instantly in user's chat window.
- [ ] Image upload: select image <= 3MB; it appears inline for both sides and is reachable at `/uploads/chat/<file>`.
- [ ] Roulette: `roulette.html` shows inline wheel at `#inline-spin-area`, spin plays audio (if `client/black_trade/assets/roulette-spin.mp3` exists), and wheel rotates to winner while slot-track animates.

Debugging tips
- Check server logs in the terminal for SSE connect/disconnect messages: server prints `[SSE] user <id> connected` and admin connects as well.
- If SSE events aren't arriving, ensure the browser's console shows no network errors (CORS or authorization). The EventSource uses `?token=<jwt>` for auth.
- Use Network tab -> EventSource to inspect incoming SSE frames.

If you want, I can run an automated verification script that simulates a user and an admin (requires installing `node-fetch` and `eventsource` packages) and report results — say "yes run automated" and I'll proceed.
