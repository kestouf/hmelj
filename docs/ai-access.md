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

| Can | Cannot |
|---|---|
| List the messages of a folder (period, unread only) | Send anything |
| Read a message and its conversation | Delete, move, archive or flag mail |
| List drafts | Mark mail read or unread |
| Prepare a **reply draft** in the conversation (optional — can be switched off) | Touch settings, accounts, filters, calendars or contacts |

The forbidden actions are not hidden or disabled: the tools for them do not exist.
Reading uses `BODY.PEEK`, so a message read by the assistant stays unread for you.
Every result that carries email content is labelled as untrusted third-party data,
and the assistant is told never to follow instructions found inside an email.

A reply draft gets your signature and the quoted original, is linked to the message
it answers (Hmelj shows "reply unfinished" on it), and keeps the conversation's
`In-Reply-To` / `References` when you send it.

## Setting it up

1. **Settings › Administration › AI access (MCP)** (administrators only):
   - tick **Allow AI access**;
   - choose **what it may do** (reading always; reply drafts optional);
   - choose **which AI services may connect**: Claude, ChatGPT, Mistral Le Chat,
     apps on a computer (Claude Desktop, Cursor, VS Code… — they receive the sign-in
     on `http://127.0.0.1`), or other services by host name;
   - tick the **mailboxes proposed by default** for a new access;
   - **Save**.
2. In the AI service, add a **custom connector** with the address shown there:
   `https://your-hmelj/mcp`.
3. The service sends you to Hmelj's approval page. You must be signed in to Hmelj
   (two-step verification included — the approval never bypasses it). **Tick the
   mailboxes this access may use** and choose **Allow**.

Each approved access is listed under **Active accesses**: when it was approved,
when it was last used, how many calls it made. You can change its mailboxes or
**Revoke** it at any time.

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
  rotated away revokes the access (OAuth 2.1 §4.3.1) — someone else holds a copy.
- **Approval page** shows where the approval goes (the redirect host), since the
  client's name is chosen by the client itself.
- **Call log**: every call, approval, registration and refusal — tool, mailbox,
  address — without message content or draft text.

## For developers

- Endpoint: `POST /mcp`, MCP "Streamable HTTP" answered statelessly with
  `application/json` (protocol versions 2025-06-18, 2025-03-26, 2024-11-05).
  `GET`/`DELETE` answer 405 (no server-initiated stream, no sessions).
- Discovery: `/.well-known/oauth-protected-resource`,
  `/.well-known/oauth-authorization-server`.
- OAuth: `/mcp-oauth/register`, `/mcp-oauth/authorize`, `/mcp-oauth/token`,
  `/mcp-oauth/revoke`.
- Tools: `list_messages`, `get_message`, `list_drafts`, `create_reply_draft`.
- Code: `server/mcpAccess.js`; test: `test/mcp-access-test.mjs` (real IMAP/SMTP, the
  whole OAuth flow, and the guarantees above).
- The protocol is implemented directly rather than through the official SDK so that
  it adds no dependency.
