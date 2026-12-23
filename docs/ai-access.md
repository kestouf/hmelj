# AI access over MCP

Hmelj can let an AI assistant work with your mail **without giving it a mailbox
password and without letting it do anything you would regret**. It speaks the
[Model Context Protocol](https://modelcontextprotocol.io) (MCP), so any MCP client
can use it: Claude and ChatGPT custom connectors, Claude Desktop, Cursor, VS Code,
or your own script.

Typical use: a scheduled assistant reads the morning's mail and prepares reply
drafts; you review, edit and send them yourself.

It is **off by default**, and no mailbox is visible until you tick one.

## What the assistant can and cannot do

Reading is always allowed. Everything else is a permission ticked **per access**, on
its approval page, and editable afterwards in Settings › Administration › AI access:

| Permission | Tools | Default |
|---|---|---|
| Read (always) | `list_messages`, `get_message`, `list_drafts`, `list_folders` | — |
| Prepare reply drafts | `create_reply_draft` | ticked |
| Organise | `move_messages`, `archive_messages`, `mark_messages`, `trash_messages` | off |
| Leave a report | `leave_report` | off |
| Send a draft it prepared | `send_draft` | off |

**Never, whatever is ticked**: delete permanently, empty the Trash, write a new
message or write to someone outside the conversation, touch settings, accounts,
filters, calendars or contacts. Those tools do not exist.

- `trash_messages` moves to the Trash, where you can recover mail; messages already
  in the Trash are refused.
- `leave_report` files a text report in the mailbox's own Inbox, from “AI assistant — name
  of the key”. It is filed, not sent, and takes no recipient: a morning summary can reach
  you by mail without the assistant being able to write to anyone. At most 10 a day.
- `send_draft` sends only a draft **that access** prepared with `create_reply_draft`,
  **unchanged** (same recipients, same subject — a draft you edited, you send
  yourself), and the caller must repeat its recipients and subject, so what you
  approve in the AI service is what goes out. At most 20 a day per access; every
  send is logged and pushed to your devices. It is meant to follow your go-ahead in
  the conversation: in Claude, set this tool to **"Always ask"** so the app itself
  asks you before each send. For a task that runs alone, use an access key without
  this permission (below) — that limit is Hmelj's own, and holds whatever the AI
  service is set to.

Reading uses `BODY.PEEK`, so a message read by the assistant stays unread for you.
Every result that carries email content is labelled as untrusted third-party data,
and the assistant is told never to follow instructions found inside an email.

A reply draft gets your signature and the quoted original, is linked to the message
it answers (Hmelj shows "reply unfinished" on it), and keeps the conversation's
`In-Reply-To` / `References` when you send it.

## Setting it up

1. **Settings › Administration › AI access (MCP)** (administrators only):
   - tick **Allow AI access**;
   - choose whether **reply drafts** are ticked by default for a new access;
   - choose **which AI services may connect**: Claude, ChatGPT, Mistral Le Chat,
     apps on a computer (Claude Desktop, Cursor, VS Code… — they receive the sign-in
     on `http://127.0.0.1`), or other services by host name;
   - tick the **mailboxes proposed by default** for a new access;
   - **Save**.
2. In the AI service, add a **custom connector** with the address shown there:
   `https://your-hmelj/mcp`.
3. The service sends you to Hmelj's approval page. You must be signed in to Hmelj
   (two-step verification included — the approval never bypasses it). **Tick the
   mailboxes this access may use and what it may do**, and choose **Allow**.

Each approved access is listed under **Active accesses**: when it was approved,
when it was last used, how many calls it made. You can change its mailboxes or
**Revoke** it at any time.

### Access keys: different rights for different uses

One AI service often plays several parts: the chat you are watching, and a scheduled
task nobody is watching. Under **Access keys**, create a key for each use, with a name,
its mailboxes and its permissions. It gets its own address, for example
`https://your-hmelj/mcp/morning-assistant`; add that as a **separate connector** and
approve it like any other.

- The key decides: its approval page shows what it gives and offers nothing to tick.
  Changing the key applies at once to whatever is connected with it; deleting it ends
  those accesses. Renaming keeps the address.
- The address is not a secret — connecting to it still takes the owner's approval —
  and a token issued for one address is refused at all others.
- Keys are optional. `https://your-hmelj/mcp` keeps working on its own.
- **Make sure the task only has its own key.** In Claude, a scheduled task created from
  a conversation can use every connector of your account except the tools turned off in
  that conversation: turn the wider connector off there before creating the task.

### Tools that cannot do OAuth

Under **Access token**, create a named token for a script, an automation (n8n,
Home Assistant…) or a local AI. It is shown once; send it as
`Authorization: Bearer hmj_…` to `/mcp`. It gets the mailboxes ticked by default,
which you can change afterwards like any other access.

## Security

- **OAuth 2.1** with PKCE (S256 only), dynamic client registration (RFC 7591) limited
  to the services you allowed, authorization-server and protected-resource metadata
  (RFC 8414, RFC 9728). Access tokens last one hour and live only in memory;
  refresh tokens rotate on every use and are stored hashed, as are access tokens
  you create.
- **Approval** requires a signed-in administrator, on the same session that was shown
  the page, from Hmelj's own origin.
- **Audience-bound tokens**: each key is described as an authorization server of its own
  (issuer `/mcp/<key>`), and the RFC 8707 `resource` parameter is honoured; a token is
  only accepted at the address it was issued for.
- **Per-access mailboxes**: an access sees only the mailboxes ticked for it, and only
  among those its approver owns (never one merely shared with them).
- **Rate limits**: 30 calls a minute and 600 an hour per access; registration and
  token requests are limited per address.
- **Optional IP filter**: only accept calls from given IPv4 ranges. One click fills in
  the ranges Anthropic publishes for its connectors. Behind a reverse proxy, set
  `TRUST_PROXY=1` (one proxy) so Hmelj sees the real caller — never `TRUST_PROXY=true`, which lets a
  caller choose its own address with `X-Forwarded-For` and walk past the filter; the call log shows the address of every
  call, so you can check before turning the filter on.
- **Stolen refresh token**: refresh tokens rotate, and presenting one that was already
  rotated away revokes the access (OAuth 2.1 §4.3.1) — someone else holds a copy. The one
  just replaced is tolerated for a minute, for a retry or two sessions refreshing at once.
- **Approval page** shows where the approval goes (the redirect host), since the
  client's name is chosen by the client itself.
- **Call log**: every call, approval, registration and refusal — tool, mailbox,
  address — without message content or draft text.

## For developers

- Endpoint: `POST /mcp` (and `POST /mcp/<key>`), MCP "Streamable HTTP" answered statelessly with
  `application/json` (protocol versions 2025-06-18, 2025-03-26, 2024-11-05).
  `GET`/`DELETE` answer 405 (no server-initiated stream, no sessions).
- Discovery: `/.well-known/oauth-protected-resource`,
  `/.well-known/oauth-authorization-server`, each also with `/mcp/<key>` appended.
- OAuth: `/mcp-oauth/register`, `/mcp-oauth/authorize`, `/mcp-oauth/token`,
  `/mcp-oauth/revoke`.
- Tools: see the table above.
- Code: `server/mcpAccess.js`; test: `test/mcp-access-test.mjs` (real IMAP/SMTP, the
  whole OAuth flow, and the guarantees above).
- The protocol is implemented directly rather than through the official SDK so that
  it adds no dependency.
