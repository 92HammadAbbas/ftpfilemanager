# FTPManager Pro

A fast, secure, mobile-friendly dual-mode web file manager for **FTP, FTPS, and SFTP** built with Node.js and Express.

## Features

- **Protocols**: FTP/FTPS (auto-negotiation or explicit TLS 1.2+), plain FTP, and SFTP (password or SSH private key).
- **Encrypted Credential Vault**: Client-side `PBKDF2-SHA256` + `AES-256-GCM` vault stored in `localStorage` with Connect, **Edit**, Delete, Lock, Master Key update, and encrypted Export/Import backups.
- **Security**: `helmet` strict CSP (no inline scripts), CSRF protection, login rate limiting, per-session async FIFO mutex for safe socket operations, path traversal protection, zip-bomb & symlink guards, TOFU SFTP host-key pinning, and optional private-host blocking.
- **Performance**: Gzip compression, memory-streamed editor reads/saves, HTTP `Range` media streaming, live-streamed zip downloads, concurrent SFTP uploads, lazy-loaded Ace editor, and short-TTL directory caching.
- **File Explorer**: Responsive desktop & mobile views, **List / Grid** toggle (with image thumbnails), sortable columns, file-type filter chips, dotfiles toggle, per-server folder bookmarks, drag-and-drop onto folders, recursive deep search, batch rename, duplicate in place, `chmod` permissions editor, and properties modal.
- **Multi-Tab Code Editor**: Powered by Ace Editor with undo/redo, word wrap, tab size toggle, go-to-line, find/replace, copy-all, download, dirty tracking, and mobile quick accessory strip.

## Quick Start

1. Install dependencies:
   ```bash
   npm install
   ```
2. Create your `.env` file from `.env.example` and set a strong `SESSION_SECRET`:
   ```bash
   cp .env.example .env
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
3. Start the server:
   ```bash
   npm start
   ```
4. Open `http://localhost:8100` in your browser.

## Environment Variables

See [`.env.example`](.env.example) for all available options (`SESSION_SECRET`, `PORT`, `IDLE_TIMEOUT_MIN`, `TRUST_PROXY`, `SECURE_COOKIES`, `BLOCK_PRIVATE_HOSTS`, upload/edit/unzip limits, and `SFTP_UPLOAD_CONCURRENCY`).

> **Security note**: Never commit your `.env` file. It is already listed in `.gitignore`.
