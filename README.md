# FTPManager

[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/express-4.x-000000?style=flat-square&logo=express&logoColor=white)](https://expressjs.com/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

A lightweight, self-hosted web file manager for **FTP, FTPS, and SFTP**. Designed to feel responsive on both desktop and phone without needing a heavy desktop client or a frontend build step.

![FTPManager Preview](photo.png)

---

## Highlights

- **Multi-Protocol Support** — FTP/FTPS (auto-negotiation or strict explicit TLS 1.2+), plain FTP, and SFTP with password or SSH private key auth.
- **Client-Side Encrypted Vault** — Saved server profiles live in your browser encrypted with `PBKDF2-SHA256` (310k iterations) and `AES-256-GCM`. Supports adding, editing, deleting, locking, master password rotation, and encrypted JSON export/import.
- **Modern File Explorer** — List and grid views (with lazy image thumbnails), sortable columns, file-type filter chips, dotfiles toggle, per-server folder bookmarks, drag-and-drop onto folders, recursive deep search, batch rename with live preview, duplicate in place, `chmod` editor, and file properties.
- **Multi-Tab Code Editor** — Built on Ace Editor (lazy-loaded only when needed) with separate undo/redo stacks per tab, word wrap, tab size toggle (`2`/`4`), go-to-line, find/replace, copy-all, download, dirty indicators, and a mobile quick-action strip.
- **Transfers & Archives** — Drag-and-drop file uploads, full folder uploads (`webkitdirectory`), upload cancellation, conflict handling (`Overwrite` / `Keep Both` / `Skip`), server-side zip/unzip, and live-streamed zip downloads.
- **Hardened & Fast** — Gzip compression, memory-streamed editor reads/saves, HTTP `Range` media streaming, concurrent SFTP uploads, per-session FIFO socket mutex, strict CSP (no inline scripts), CSRF checks, login rate limiting, path-traversal guards, zip-bomb/symlink protection, and TOFU SSH host-key pinning.

---

## Getting Started

### Requirements
- Node.js 18+ (tested on Node 24)
- npm

### Installation

```bash
git clone https://github.com/92HammadAbbas/ftpfilemanager.git
cd ftpfilemanager
npm install
```

### Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Generate a random secret for `SESSION_SECRET`:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Paste that value into `.env`, then start the server:

```bash
npm start
```

Open `http://localhost:8100` in your browser.

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SESSION_SECRET` | ephemeral random | Key used to sign the `ftpm.sid` session cookie |
| `PORT` | `8100` | HTTP port the server listens on |
| `IDLE_TIMEOUT_MIN` | `15` | Session inactivity timeout in minutes |
| `TRUST_PROXY` | `false` | Set `true` or hop count when running behind Nginx/Cloudflare |
| `SECURE_COOKIES` | `auto` | Force `true`, `false`, or `auto` for cookie `Secure` flag |
| `BLOCK_PRIVATE_HOSTS` | `false` | Set `true` to block RFC1918/loopback FTP/SFTP targets |
| `MAX_EDIT_SIZE_MB` | `15` | Maximum file size opened in the web editor |
| `MAX_UPLOAD_FILE_MB` | `250` | Maximum single uploaded file size |
| `MAX_UPLOAD_FILES` | `200` | Maximum files per upload batch |
| `MAX_UNZIP_BYTES_MB` | `500` | Uncompressed extraction cap for `/api/unzip` |
| `MAX_UNZIP_ENTRIES` | `10000` | Maximum entry count for `/api/unzip` |
| `SFTP_UPLOAD_CONCURRENCY` | `3` | Parallel SSH channel uploads (1–6) |

---

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `/` | Focus folder search / deep search |
| `Ctrl+A` | Select all visible items |
| `F2` | Rename selected item |
| `Delete` | Delete selected item(s) |
| `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Copy / Cut / Paste clipboard |
| `Alt+↑` or `Backspace` | Go to parent folder |
| `←` / `→` | Previous / Next item in Media Viewer |
| `Ctrl+S` / `Ctrl+G` | Save / Go to line in Editor |
| `Esc` | Close active modal, menu, or sheet |

---

## Project Structure

```text
ftpfilemanager/
├── public/
│   ├── index.html      # UI layout, responsive styles, modals
│   └── app.js          # Explorer, vault, editor tabs, uploads, shortcuts
├── server.js           # Express server, FTP/FTPS/SFTP pool, API routes
├── .env.example        # Sample environment configuration
├── .gitignore
├── package.json
├── LICENSE
└── README.md
```

---

## Deployment Notes

- Run behind a reverse proxy (Nginx, Caddy, Cloudflare) with HTTPS in production and set `TRUST_PROXY=1`.
- Sessions currently use Express's in-memory store, so restarting the server disconnects active sessions.
- For public internet deployments, set `BLOCK_PRIVATE_HOSTS=true` if you don't need connections to local/LAN addresses.

---

## License

Licensed under the [MIT License](LICENSE).
