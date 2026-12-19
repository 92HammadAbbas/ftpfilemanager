const dns = require('dns');
if (dns.setDefaultResultOrder) {
    dns.setDefaultResultOrder('ipv4first');
}

const express = require('express');
const session = require('express-session');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const fsp = fs.promises;
const net = require('net');
const crypto = require('crypto');
const { Writable, Readable, PassThrough } = require('stream');
const basicFTP = require('basic-ftp');
const SftpClient = require('ssh2-sftp-client');
const archiver = require('archiver');
const extractZip = require('extract-zip');
const helmet = require('helmet');
const compression = require('compression');
const { rateLimit } = require('express-rate-limit');

// Load .env if present (zero-dependency; does not override existing env vars)
(function loadEnvFile() {
    const envPath = path.join(__dirname, '.env');
    if (!fs.existsSync(envPath)) return;
    try {
        const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
        for (const rawLine of lines) {
            const line = rawLine.trim();
            if (!line || line.startsWith('#')) continue;
            const eqIdx = line.indexOf('=');
            if (eqIdx <= 0) continue;
            const key = line.slice(0, eqIdx).trim();
            let val = line.slice(eqIdx + 1).trim();
            if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
                val = val.slice(1, -1);
            }
            if (key && process.env[key] === undefined) {
                process.env[key] = val;
            }
        }
    } catch (e) {
        console.warn('[ENV] Failed to read .env:', e.message);
    }
})();

// ==========================================
// CONFIGURATION
// ==========================================
const PORT = parseInt(process.env.PORT, 10) || 8100;
const IDLE_TIMEOUT_MS = (parseInt(process.env.IDLE_TIMEOUT_MIN, 10) || 15) * 60 * 1000;
const MAX_EDIT_SIZE_MB = parseInt(process.env.MAX_EDIT_SIZE_MB, 10) || 15;
const MAX_EDIT_SIZE_BYTES = MAX_EDIT_SIZE_MB * 1024 * 1024;
const MAX_UPLOAD_FILE_MB = parseInt(process.env.MAX_UPLOAD_FILE_MB, 10) || 250;
const MAX_UPLOAD_FILE_BYTES = MAX_UPLOAD_FILE_MB * 1024 * 1024;
const MAX_UPLOAD_FILES = parseInt(process.env.MAX_UPLOAD_FILES, 10) || 200;
const MAX_UNZIP_BYTES = (parseInt(process.env.MAX_UNZIP_BYTES_MB, 10) || 500) * 1024 * 1024;
const MAX_UNZIP_ENTRIES = parseInt(process.env.MAX_UNZIP_ENTRIES, 10) || 10000;
const BLOCK_PRIVATE_HOSTS = process.env.BLOCK_PRIVATE_HOSTS === 'true';
const SFTP_UPLOAD_CONCURRENCY = Math.max(1, Math.min(6, parseInt(process.env.SFTP_UPLOAD_CONCURRENCY, 10) || 3));
const KEEP_ALIVE_PING_TIMEOUT_MS = 10000;
const COOKIE_NAME = 'ftpm.sid';
const STREAM_CACHE_TTL_MS = 20 * 60 * 1000;

let SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET) {
    SESSION_SECRET = crypto.randomBytes(32).toString('hex');
    console.warn('[SECURITY] SESSION_SECRET env var not set; generated ephemeral CSPRNG secret. Set SESSION_SECRET to persist sessions across restarts.');
}

const app = express();
app.disable('x-powered-by');

if (process.env.TRUST_PROXY === 'true' || process.env.TRUST_PROXY === '1') {
    app.set('trust proxy', 1);
} else if (process.env.TRUST_PROXY && !Number.isNaN(Number(process.env.TRUST_PROXY))) {
    app.set('trust proxy', Number(process.env.TRUST_PROXY));
}

const uploadsDir = path.join(__dirname, 'uploads');
const streamCacheDir = path.join(uploadsDir, 'stream_cache');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
if (!fs.existsSync(streamCacheDir)) fs.mkdirSync(streamCacheDir, { recursive: true });

// ==========================================
// STARTUP JANITOR: WIPE ORPHANED TEMP FILES
// ==========================================
(async () => {
    try {
        const entries = await fsp.readdir(uploadsDir);
        await Promise.allSettled(
            entries.map(f => fsp.rm(path.join(uploadsDir, f), { recursive: true, force: true }))
        );
        await fsp.mkdir(streamCacheDir, { recursive: true });
    } catch (e) {
        console.error('Startup sweep error:', e.message);
    }
})();

// ==========================================
// SECURITY HEADERS, COMPRESSION & STATIC
// ==========================================
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", 'https://cdnjs.cloudflare.com'],
            styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
            fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
            imgSrc: ["'self'", 'data:', 'blob:'],
            mediaSrc: ["'self'", 'blob:'],
            connectSrc: ["'self'"],
            workerSrc: ["'self'", 'blob:'],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'"],
            frameAncestors: ["'none'"]
        }
    },
    crossOriginEmbedderPolicy: false
}));

app.use(compression({ threshold: 1024 }));

app.use(express.static(path.join(__dirname, 'public'), {
    etag: true,
    setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html') || filePath.endsWith('.js') || filePath.endsWith('.css')) {
            res.setHeader('Cache-Control', 'no-cache');
        } else {
            res.setHeader('Cache-Control', 'public, max-age=3600');
        }
    }
}));

// ==========================================
// SESSION & BODY PARSING
// ==========================================
let cookieSecure = 'auto';
if (process.env.SECURE_COOKIES === 'true') cookieSecure = true;
else if (process.env.SECURE_COOKIES === 'false') cookieSecure = false;

app.use(session({
    name: COOKIE_NAME,
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
        maxAge: IDLE_TIMEOUT_MS,
        httpOnly: true,
        sameSite: 'lax',
        secure: cookieSecure
    }
}));

// Global small body limit before auth; larger limits are applied only to authenticated save/create routes
const smallJsonParser = express.json({ limit: '1mb' });
const largeJsonParser = express.json({ limit: `${MAX_EDIT_SIZE_MB + 5}mb` });
app.use((req, res, next) => {
    if (req.path === '/api/save' || req.path === '/api/create-file') return next();
    return smallJsonParser(req, res, next);
});
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// Rate limiters
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: { error: 'Too many failed login attempts. Please try again in 15 minutes.' }
});

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 1200,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please slow down.' }
});
app.use('/api', apiLimiter);

// CSRF defense-in-depth for state-changing API calls
app.use('/api', (req, res, next) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();

    const secFetchSite = req.get('sec-fetch-site');
    if (secFetchSite && secFetchSite.toLowerCase() === 'cross-site') {
        return res.status(403).json({ error: 'Cross-site request blocked.' });
    }

    const hostHeader = (req.get('host') || '').toLowerCase();
    const origin = req.get('origin');
    if (origin) {
        try {
            if (new URL(origin).host.toLowerCase() !== hostHeader) {
                return res.status(403).json({ error: 'Origin mismatch.' });
            }
        } catch {
            return res.status(403).json({ error: 'Invalid Origin header.' });
        }
    } else {
        const referer = req.get('referer');
        if (referer) {
            try {
                if (new URL(referer).host.toLowerCase() !== hostHeader) {
                    return res.status(403).json({ error: 'Referer mismatch.' });
                }
            } catch {
                return res.status(403).json({ error: 'Invalid Referer header.' });
            }
        }
    }

    if (req.get('x-requested-with') !== 'FTPManager') {
        return res.status(403).json({ error: 'Missing required CSRF header.' });
    }

    next();
});

const upload = multer({
    dest: uploadsDir,
    limits: {
        fileSize: MAX_UPLOAD_FILE_BYTES,
        files: MAX_UPLOAD_FILES
    }
});

// ==========================================
// FILE CLASSIFICATION CONSTANTS
// ==========================================
const TEXT_EXTS = new Set([
    'txt', 'html', 'htm', 'css', 'scss', 'sass', 'less', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx',
    'json', 'jsonc', 'json5', 'xml', 'svg', 'md', 'markdown', 'py', 'php', 'phtml', 'rb', 'java',
    'c', 'cpp', 'cc', 'h', 'hpp', 'cs', 'go', 'rs', 'sql', 'yaml', 'yml', 'sh', 'bash', 'zsh',
    'bat', 'cmd', 'ps1', 'env', 'ini', 'conf', 'config', 'cfg', 'log', 'dockerfile', 'gitignore',
    'gitattributes', 'gitmodules', 'editorconfig', 'npmrc', 'nvmrc', 'prettierrc', 'eslintrc',
    'lock', 'toml', 'lua', 'r', 'swift', 'kt', 'kts', 'dart', 'vue', 'svelte', 'astro', 'graphql',
    'gql', 'prisma', 'htaccess', 'htpasswd', 'nginx', 'apache', 'tsv', 'csv', 'properties',
    'rst', 'adoc', 'makefile', 'license', 'readme', 'example', 'local', 'development', 'production',
    'map', 'patch', 'diff', 'tf', 'tfvars', 'proto', 'gradle', 'cmake', 'service', 'socket'
]);

const TEXT_BASENAMES = new Set([
    'makefile', 'dockerfile', 'vagrantfile', 'procfile', 'gemfile', 'rakefile',
    'license', 'licence', 'readme', 'changelog', 'authors', 'notice', 'contributing',
    'cmakelists.txt', 'robots.txt', 'humans.txt', '.htaccess', '.htpasswd', '.env',
    '.gitignore', '.gitattributes', '.editorconfig', '.npmrc', '.dockerignore', '.eslintrc',
    '.prettierrc', '.bashrc', '.zshrc', '.profile'
]);

const MEDIA_EXTS = new Set([
    'jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp', 'avif',
    'mp4', 'webm', 'ogg', 'ogv', 'mov', 'm4v',
    'mp3', 'wav', 'flac', 'aac', 'm4a', 'oga', 'opus'
]);

const ARCHIVE_EXTS = new Set(['zip', 'tar', 'gz', 'rar', '7z', 'bz2', 'tgz', 'xz']);

const ALREADY_COMPRESSED_EXTS = new Set([
    'zip', 'gz', 'tgz', 'bz2', 'xz', 'rar', '7z',
    'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif',
    'mp4', 'webm', 'mov', 'm4v', 'mp3', 'aac', 'm4a', 'ogg', 'opus', 'flac', 'woff', 'woff2'
]);

const MEDIA_MIME_MAP = {
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    gif: 'image/gif',
    webp: 'image/webp',
    ico: 'image/x-icon',
    bmp: 'image/bmp',
    avif: 'image/avif',
    mp4: 'video/mp4',
    webm: 'video/webm',
    ogv: 'video/ogg',
    mov: 'video/quicktime',
    m4v: 'video/mp4',
    mp3: 'audio/mpeg',
    wav: 'audio/wav',
    flac: 'audio/flac',
    aac: 'audio/aac',
    m4a: 'audio/mp4',
    ogg: 'audio/ogg',
    oga: 'audio/ogg',
    opus: 'audio/opus'
};

// ==========================================
// VALIDATION, PATH & METADATA HELPERS
// ==========================================
function httpError(status, message, extra = {}) {
    const err = new Error(message);
    err.status = status;
    Object.assign(err, extra);
    return err;
}

function sendError(res, err, fallback = 'Operation failed.') {
    const status = err && err.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    const payload = { error: (err && err.message) || fallback };
    if (err && err.code === 'HOST_KEY_MISMATCH') {
        payload.code = err.code;
        payload.fingerprint = err.fingerprint;
        payload.expectedFingerprint = err.expectedFingerprint;
    }
    res.status(status).json(payload);
}

// Strict POSIX path normalizer: converts backslashes first and rejects null bytes & '..' traversal
function cleanPath(p, allowEmpty = true) {
    if (p === undefined || p === null || p === '') {
        if (allowEmpty) return '';
        throw httpError(400, 'Path is required.');
    }
    if (typeof p !== 'string') throw httpError(400, 'Invalid path type.');
    if (p.includes('\0')) throw httpError(400, 'Invalid null byte in path.');

    const replaced = p.replace(/\\/g, '/').trim();
    const rawParts = replaced.split('/');
    const safeParts = [];

    for (const part of rawParts) {
        if (!part || part === '.') continue;
        if (part === '..') throw httpError(400, 'Path traversal ("..") is not allowed.');
        safeParts.push(part);
    }

    const result = safeParts.join('/');
    if (!allowEmpty && !result) throw httpError(400, 'Path cannot be empty or root.');
    return result;
}

function sanitizePathSegment(name) {
    if (typeof name !== 'string') throw httpError(400, 'Invalid name.');
    if (name.includes('\0')) throw httpError(400, 'Invalid null byte in name.');
    const normalized = name.replace(/\\/g, '/').trim();
    const base = path.posix.basename(normalized);
    if (!base || base === '.' || base === '..') {
        throw httpError(400, 'Invalid file or folder name.');
    }
    return base;
}

function sanitizeZipName(raw) {
    let zipName = path.posix.basename((typeof raw === 'string' ? raw : '').replace(/\\/g, '/').trim() || 'archive.zip');
    zipName = zipName.replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').trim();
    if (!zipName || zipName === '.' || zipName === '..') zipName = 'archive.zip';
    if (!zipName.toLowerCase().endsWith('.zip')) zipName += '.zip';
    return zipName;
}

function isSubPathOrSame(parentPath, candidatePath) {
    const parent = cleanPath(parentPath, true);
    const candidate = cleanPath(candidatePath, true);
    if (!parent) return true;
    return candidate === parent || candidate.startsWith(parent + '/');
}

function isValidPathsArray(paths) {
    return Array.isArray(paths) && paths.length > 0 && paths.every(p => typeof p === 'string' && p.length > 0);
}

function extractExtension(filename) {
    if (!filename) return '';
    const lower = filename.toLowerCase();
    if (lower.startsWith('.') && lower.indexOf('.', 1) === -1) {
        return lower.slice(1);
    }
    const ext = path.posix.extname(lower);
    return ext ? ext.slice(1) : '';
}

function classifyFile(name, isDir) {
    if (isDir) return { ext: '', category: 'folder' };
    const ext = extractExtension(name);
    const lower = name.toLowerCase();
    if (TEXT_BASENAMES.has(lower) || TEXT_EXTS.has(ext) || lower.includes('.env.') || ext === '') {
        return { ext, category: 'text' };
    }
    if (MEDIA_EXTS.has(ext)) return { ext, category: 'media' };
    if (ARCHIVE_EXTS.has(ext)) return { ext, category: 'archive' };
    return { ext, category: 'binary' };
}

function formatHumanSize(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '-';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function digitToRwx(digit) {
    const n = Number(digit) & 7;
    return ((n & 4) ? 'r' : '-') + ((n & 2) ? 'w' : '-') + ((n & 1) ? 'x' : '-');
}

function rwxToDigit(str) {
    if (typeof str !== 'string') return 0;
    let d = 0;
    if (str.includes('r')) d |= 4;
    if (str.includes('w')) d |= 2;
    if (str.includes('x') || str.includes('s') || str.includes('t')) d |= 1;
    return d;
}

function formatPermissions(connType, entry) {
    if (connType === 'sftp' && entry.rights) {
        const u = rwxToDigit(entry.rights.user);
        const g = rwxToDigit(entry.rights.group);
        const o = rwxToDigit(entry.rights.other);
        return {
            octal: `${u}${g}${o}`,
            text: `${digitToRwx(u)}${digitToRwx(g)}${digitToRwx(o)}`
        };
    }
    if (connType !== 'sftp' && entry.permissions) {
        const p = entry.permissions;
        const u = typeof p.user === 'number' ? (p.user & 7) : rwxToDigit(p.user);
        const g = typeof p.group === 'number' ? (p.group & 7) : rwxToDigit(p.group);
        const o = typeof p.world === 'number' ? (p.world & 7) : rwxToDigit(p.world);
        return {
            octal: `${u}${g}${o}`,
            text: `${digitToRwx(u)}${digitToRwx(g)}${digitToRwx(o)}`
        };
    }
    return { octal: null, text: null };
}

function extractModifyTimeMs(entry) {
    if (entry.modifiedAt instanceof Date && !Number.isNaN(entry.modifiedAt.getTime())) {
        return entry.modifiedAt.getTime();
    }
    if (typeof entry.modifyTime === 'number' && entry.modifyTime > 0) {
        return entry.modifyTime;
    }
    if (entry.rawModifiedAt) {
        const parsed = Date.parse(entry.rawModifiedAt);
        if (!Number.isNaN(parsed)) return parsed;
    }
    return null;
}

function isMetadataIp(ip) {
    const lower = (ip || '').toLowerCase();
    return (
        lower === '169.254.169.254' ||
        lower === '169.254.170.2' ||
        lower === '::ffff:169.254.169.254' ||
        lower === 'fd00:ec2::254'
    );
}

function isPrivateOrLocalIp(ip) {
    const lower = (ip || '').toLowerCase();
    if (lower.startsWith('::ffff:')) return isPrivateOrLocalIp(lower.slice(7));
    if (net.isIPv4(lower)) {
        const [a, b] = lower.split('.').map(Number);
        if (a === 10 || a === 127 || a === 0) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 169 && b === 254) return true;
        if (a === 100 && b >= 64 && b <= 127) return true;
        return false;
    }
    if (net.isIPv6(lower)) {
        return lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80');
    }
    return false;
}

async function validateRemoteHost(rawHost) {
    if (typeof rawHost !== 'string') throw httpError(400, 'Host is required.');
    const host = rawHost.trim();
    if (!host) throw httpError(400, 'Host is required.');
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(host)) {
        throw httpError(400, 'Enter only the hostname or IP (without ftp:// or sftp://).');
    }
    if (/[\s\0/@]/.test(host) || host.length > 255) {
        throw httpError(400, 'Invalid host format.');
    }

    const lower = host.toLowerCase();
    if (lower === 'metadata.google.internal' || isMetadataIp(lower)) {
        throw httpError(403, 'Connections to cloud metadata addresses are blocked.');
    }

    if (net.isIP(host)) {
        if (BLOCK_PRIVATE_HOSTS && isPrivateOrLocalIp(host)) {
            throw httpError(403, 'Connections to private or loopback addresses are disabled.');
        }
        return host;
    }

    // Check resolved address against metadata IPs (and private IPs if configured)
    try {
        const res = await dns.promises.lookup(host, { all: true });
        for (const addr of res) {
            if (isMetadataIp(addr.address)) {
                throw httpError(403, 'Resolved host points to a blocked cloud metadata address.');
            }
            if (BLOCK_PRIVATE_HOSTS && isPrivateOrLocalIp(addr.address)) {
                throw httpError(403, 'Resolved host points to a private or loopback address.');
            }
        }
    } catch (err) {
        if (err.status) throw err;
        // Let the FTP/SFTP client raise a clear DNS error if unresolvable
    }

    return host;
}

function normalizeProtocolMode(mode) {
    const m = String(mode || 'ftp-auto').toLowerCase();
    if (m === 'sftp') return { mode: 'sftp', exactMode: 'sftp' };
    if (m === 'ftps') return { mode: 'ftp', exactMode: 'ftps' };
    if (m === 'ftp-plain') return { mode: 'ftp', exactMode: 'ftp' };
    // Backwards-compatibility: old profiles stored mode: 'ftp' expecting auto FTPS/FTP negotiation
    if (m === 'ftp' || m === 'ftp-auto') return { mode: 'ftp', exactMode: null };
    throw httpError(400, 'Invalid protocol mode.');
}

function safeEqualStrings(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function formatOpenSshFingerprint(hashedOrKey) {
    if (Buffer.isBuffer(hashedOrKey)) {
        const digest = crypto.createHash('sha256').update(hashedOrKey).digest('base64').replace(/=+$/, '');
        return `SHA256:${digest}`;
    }
    const str = String(hashedOrKey || '').trim();
    if (/^[0-9a-f]{64}$/i.test(str)) {
        const b64 = Buffer.from(str, 'hex').toString('base64').replace(/=+$/, '');
        return `SHA256:${b64}`;
    }
    const digest = crypto.createHash('sha256').update(str, 'utf8').digest('base64').replace(/=+$/, '');
    return `SHA256:${digest}`;
}

function isFtpAuthError(err) {
    if (!err) return false;
    if (err.code === 530 || err.code === 332) return true;
    const msg = String(err.message || '');
    return /\b530\b|login incorrect|authentication failed|invalid credentials|password/i.test(msg);
}

function createMemoryCollector(maxBytes) {
    const chunks = [];
    let total = 0;
    const writable = new Writable({
        write(chunk, _encoding, callback) {
            total += chunk.length;
            if (total > maxBytes) {
                callback(httpError(413, `File exceeds ${MAX_EDIT_SIZE_MB}MB Editor limit. Please download it.`));
                return;
            }
            chunks.push(chunk);
            callback();
        }
    });
    writable.getBuffer = () => Buffer.concat(chunks, total);
    return writable;
}

async function unlinkSafe(filePath) {
    if (!filePath) return;
    try {
        await fsp.unlink(filePath);
    } catch { }
}

async function rmSafe(targetPath) {
    if (!targetPath) return;
    try {
        await fsp.rm(targetPath, { recursive: true, force: true });
    } catch { }
}

function withTimeout(promise, ms, label = 'Operation timed out') {
    let timer;
    return Promise.race([
        promise.finally(() => clearTimeout(timer)),
        new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(label)), ms);
        })
    ]);
}

function parseByteRange(rangeHeader, totalSize) {
    if (!rangeHeader || !rangeHeader.startsWith('bytes=')) return null;
    const spec = rangeHeader.replace(/^bytes=/, '').split(',')[0].trim();
    const parts = spec.split('-');
    if (parts.length !== 2) return 'invalid';

    const startStr = parts[0].trim();
    const endStr = parts[1].trim();
    let start, end;

    if (startStr === '' && endStr === '') return 'invalid';
    if (startStr === '') {
        const suffixLen = parseInt(endStr, 10);
        if (!Number.isFinite(suffixLen) || suffixLen <= 0) return 'invalid';
        start = Math.max(0, totalSize - suffixLen);
        end = totalSize - 1;
    } else {
        start = parseInt(startStr, 10);
        end = endStr === '' ? totalSize - 1 : parseInt(endStr, 10);
    }

    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= totalSize || end < start) {
        return 'invalid';
    }
    return { start, end: Math.min(end, totalSize - 1) };
}

// ==========================================
// CONNECTION MANAGER, MUTEX & KEEP-ALIVE
// ==========================================
const connectionPool = new Map();
const streamCacheInFlight = new Map();
const nameCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function isConnAlive(conn, auth) {
    if (!conn || !conn.client) return false;
    if (auth.mode === 'sftp') return Boolean(conn.client.sftp);
    return !conn.client.closed;
}

function closeConnectionQuietly(conn) {
    if (!conn || !conn.client) return Promise.resolve();
    try {
        if (conn.type === 'sftp') {
            return Promise.resolve(conn.client.end()).catch(() => { });
        }
        conn.client.close();
    } catch { }
    return Promise.resolve();
}

async function clearSessionStreamCache(sId) {
    if (!sId) return;
    const prefix = crypto.createHash('sha256').update(sId + ':').digest('hex').slice(0, 12);
    try {
        const files = await fsp.readdir(streamCacheDir);
        await Promise.allSettled(
            files.filter(f => f.startsWith(prefix + '_')).map(f => unlinkSafe(path.join(streamCacheDir, f)))
        );
    } catch { }
}

async function destroySessionAndConn(sId, req) {
    const conn = connectionPool.get(sId);
    if (conn) {
        connectionPool.delete(sId);
        await closeConnectionQuietly(conn);
    }
    await clearSessionStreamCache(sId);
    if (req && req.session) {
        await new Promise(resolve => req.session.destroy(() => resolve()));
    }
}

async function createConnection(auth) {
    if (auth.mode === 'sftp') {
        const sftp = new SftpClient();
        let capturedFingerprint = null;
        let hostKeyMismatch = null;

        const connectOpts = {
            host: auth.host,
            port: auth.port,
            username: auth.username,
            readyTimeout: 15000,
            keepaliveInterval: 60000,
            keepaliveCountMax: 3,
            hostHash: 'sha256',
            hostVerifier: (hashedKey) => {
                capturedFingerprint = formatOpenSshFingerprint(hashedKey);
                if (auth.trustedHostKey) {
                    const expected = String(auth.trustedHostKey).trim();
                    if (!safeEqualStrings(capturedFingerprint, expected)) {
                        hostKeyMismatch = { fingerprint: capturedFingerprint, expectedFingerprint: expected };
                        return false;
                    }
                }
                return true;
            }
        };

        if (auth.privateKey && auth.privateKey.trim()) {
            connectOpts.privateKey = auth.privateKey;
            if (auth.passphrase) connectOpts.passphrase = auth.passphrase;
        } else {
            connectOpts.password = auth.password || '';
        }

        try {
            await sftp.connect(connectOpts);
        } catch (err) {
            await Promise.resolve(sftp.end()).catch(() => { });
            if (hostKeyMismatch) {
                throw httpError(
                    409,
                    'SSH server host key has changed! Connection aborted to protect against a possible man-in-the-middle attack.',
                    {
                        code: 'HOST_KEY_MISMATCH',
                        fingerprint: hostKeyMismatch.fingerprint,
                        expectedFingerprint: hostKeyMismatch.expectedFingerprint
                    }
                );
            }
            throw httpError(401, 'SFTP connection failed: ' + (err.message || 'Check host, port, and credentials.'));
        }

        const conn = {
            type: 'sftp',
            client: sftp,
            lastActivity: Date.now(),
            queue: Promise.resolve(),
            activeCount: 0,
            hostFingerprint: capturedFingerprint,
            exactMode: 'sftp'
        };

        sftp.on('error', (err) => {
            console.warn(`[SFTP Socket Warning] ${auth.host}: ${err.message}`);
        });

        return conn;
    }

    // FTP / FTPS
    const secureOptions = auth.allowInsecureTls
        ? { rejectUnauthorized: false, minVersion: 'TLSv1' }
        : { rejectUnauthorized: true, minVersion: 'TLSv1.2' };

    let resolvedMode = auth.exactMode;
    let client = new basicFTP.Client(20000);
    client.ftp.verbose = false;

    try {
        if (auth.exactMode === 'ftps') {
            await client.access({
                host: auth.host,
                port: auth.port,
                user: auth.username,
                password: auth.password || '',
                secure: true,
                secureOptions
            });
            resolvedMode = 'ftps';
        } else if (auth.exactMode === 'ftp') {
            await client.access({
                host: auth.host,
                port: auth.port,
                user: auth.username,
                password: auth.password || '',
                secure: false
            });
            resolvedMode = 'ftp';
        } else {
            // Auto mode: attempt explicit FTPS first, then fall back ONLY if error is not an auth failure
            try {
                await client.access({
                    host: auth.host,
                    port: auth.port,
                    user: auth.username,
                    password: auth.password || '',
                    secure: true,
                    secureOptions
                });
                resolvedMode = 'ftps';
            } catch (ftpsErr) {
                try { client.close(); } catch { }
                if (isFtpAuthError(ftpsErr)) {
                    throw ftpsErr;
                }
                client = new basicFTP.Client(20000);
                client.ftp.verbose = false;
                await client.access({
                    host: auth.host,
                    port: auth.port,
                    user: auth.username,
                    password: auth.password || '',
                    secure: false
                });
                resolvedMode = 'ftp';
            }
        }
    } catch (e) {
        try { client.close(); } catch { }
        let msg = e.message || 'Check host, port, and credentials.';
        if (/certificate|self[- ]signed|unable to verify|altname/i.test(msg) && !auth.allowInsecureTls) {
            msg += ' (Enable "Allow self-signed / legacy TLS" in the server profile if you trust this server.)';
        }
        throw httpError(401, 'Connection failed: ' + msg);
    }

    return {
        type: 'ftp',
        client,
        lastActivity: Date.now(),
        queue: Promise.resolve(),
        activeCount: 0,
        hostFingerprint: null,
        exactMode: resolvedMode
    };
}

async function getActiveClient(req) {
    const sId = req.sessionID;
    const auth = req.session && req.session.auth;
    if (!auth) throw httpError(401, 'Unauthenticated session.');

    let conn = connectionPool.get(sId);
    if (conn && isConnAlive(conn, auth)) {
        conn.lastActivity = Date.now();
        return conn;
    }

    if (conn) {
        connectionPool.delete(sId);
        await closeConnectionQuietly(conn);
    }

    conn = await createConnection(auth);
    if (conn.exactMode) req.session.auth.exactMode = conn.exactMode;
    if (conn.hostFingerprint) req.session.auth.trustedHostKey = conn.hostFingerprint;
    connectionPool.set(sId, conn);
    return conn;
}

// Per-session async FIFO mutex: strictly serializes operations on the remote socket
function runExclusive(conn, operation) {
    conn.activeCount++;
    conn.lastActivity = Date.now();

    const task = conn.queue.then(() => operation(conn), () => operation(conn));
    conn.queue = task.then(() => { }, () => { });

    return task.finally(() => {
        conn.activeCount = Math.max(0, conn.activeCount - 1);
        conn.lastActivity = Date.now();
    });
}

async function withClient(req, operation) {
    const conn = await getActiveClient(req);
    return runExclusive(conn, operation);
}

// Session authentication and idle timeout middleware
async function requireAuth(req, res, next) {
    if (!req.session || !req.session.auth) {
        return res.status(401).json({ error: 'Session expired. Please login again.' });
    }

    const now = Date.now();
    if (req.session.lastAccess && (now - req.session.lastAccess > IDLE_TIMEOUT_MS)) {
        await destroySessionAndConn(req.sessionID, req);
        res.clearCookie(COOKIE_NAME);
        return res.status(401).json({ error: 'Session expired after inactivity. Please login again.' });
    }

    // Do not auto-refresh idle timestamp for read-only passive polling if flagged
    if (!req.skipIdleRefresh) {
        req.session.lastAccess = now;
    }
    next();
}

// Non-blocking Keep-Alive Worker (concurrent with timeout + mutex safe)
setInterval(async () => {
    const now = Date.now();
    const entries = Array.from(connectionPool.entries());

    await Promise.allSettled(entries.map(async ([sId, conn]) => {
        if (conn.activeCount > 0) return;

        if (now - conn.lastActivity > IDLE_TIMEOUT_MS) {
            connectionPool.delete(sId);
            await closeConnectionQuietly(conn);
            await clearSessionStreamCache(sId);
            return;
        }

        // Hold an exclusive turn while pinging so no API call collides mid-NOOP
        await runExclusive(conn, async (c) => {
            try {
                if (c.type === 'sftp') {
                    await withTimeout(c.client.cwd(), KEEP_ALIVE_PING_TIMEOUT_MS, 'SFTP ping timeout');
                } else {
                    await withTimeout(c.client.send('NOOP'), KEEP_ALIVE_PING_TIMEOUT_MS, 'FTP NOOP timeout');
                }
            } catch {
                connectionPool.delete(sId);
                await closeConnectionQuietly(c);
            }
        });
    }));
}, 2 * 60 * 1000);

// Async Cron Janitor: sweeps expired temp files & stream cache
setInterval(async () => {
    const now = Date.now();
    try {
        const entries = await fsp.readdir(uploadsDir);
        await Promise.allSettled(entries.map(async (f) => {
            if (f === 'stream_cache') return;
            const fp = path.join(uploadsDir, f);
            const stat = await fsp.stat(fp);
            if (now - stat.mtimeMs > STREAM_CACHE_TTL_MS) {
                await rmSafe(fp);
            }
        }));
    } catch { }

    try {
        const cacheEntries = await fsp.readdir(streamCacheDir);
        await Promise.allSettled(cacheEntries.map(async (f) => {
            const fp = path.join(streamCacheDir, f);
            const stat = await fsp.stat(fp);
            if (now - stat.mtimeMs > STREAM_CACHE_TTL_MS) {
                await unlinkSafe(fp);
            }
        }));
    } catch { }
}, 15 * 60 * 1000);

// ==========================================
// REMOTE FILESYSTEM HELPERS
// ==========================================
async function listParentCacheGet(conn, parentDir, cache) {
    const key = parentDir || '/';
    if (cache.has(key)) return cache.get(key);
    try {
        const listing = await conn.client.list(key);
        cache.set(key, listing);
        return listing;
    } catch {
        cache.set(key, []);
        return [];
    }
}

async function checkIsDirectory(conn, remotePath, parentListingCache = new Map()) {
    const cleanP = '/' + cleanPath(remotePath, true);
    if (cleanP === '/') return true;
    const baseName = path.posix.basename(cleanP);

    if (conn.type === 'sftp') {
        try {
            const stat = await conn.client.stat(cleanP);
            return Boolean(stat.isDirectory || stat.type === 'd');
        } catch {
            return false;
        }
    }

    const remoteParent = path.posix.dirname(cleanP);
    const listing = await listParentCacheGet(conn, remoteParent === '.' ? '/' : remoteParent, parentListingCache);
    const entry = listing.find(f => f.name === baseName);
    if (entry) return Boolean(entry.isDirectory);

    // Fallback via CD/PWD (control channel only)
    try {
        const cur = await conn.client.pwd();
        await conn.client.cd(cleanP);
        await conn.client.cd(cur);
        return true;
    } catch {
        return false;
    }
}

async function checkRemoteExists(conn, remotePath, parentListingCache = new Map()) {
    const cleanP = '/' + cleanPath(remotePath, true);
    if (cleanP === '/') return true;
    if (conn.type === 'sftp') {
        const exists = await conn.client.exists(cleanP);
        return Boolean(exists);
    }
    const parentDir = path.posix.dirname(cleanP);
    const baseName = path.posix.basename(cleanP);
    const listing = await listParentCacheGet(conn, parentDir === '.' ? '/' : parentDir, parentListingCache);
    return listing.some(f => f.name === baseName);
}

async function resolveConflictDest(conn, dirClean, rawFileName, conflictMode, listingCache = new Map()) {
    const mode = ['overwrite', 'rename', 'skip'].includes(conflictMode) ? conflictMode : 'overwrite';
    const baseName = sanitizePathSegment(rawFileName);
    const candidateClean = cleanPath((dirClean ? dirClean + '/' : '') + baseName, false);
    if (mode === 'overwrite') return { destPath: '/' + candidateClean, fileName: baseName, skipped: false, renamed: false };

    const exists = await checkRemoteExists(conn, candidateClean, listingCache);
    if (!exists) return { destPath: '/' + candidateClean, fileName: baseName, skipped: false, renamed: false };

    if (mode === 'skip') return { destPath: null, fileName: baseName, skipped: true, renamed: false };

    // Auto-rename: "name (1).ext"
    const isDotfile = baseName.startsWith('.') && baseName.indexOf('.', 1) === -1;
    const ext = isDotfile ? '' : path.posix.extname(baseName);
    const stem = ext ? baseName.slice(0, -ext.length) : baseName;

    for (let i = 1; i <= 999; i++) {
        const tryName = `${stem} (${i})${ext}`;
        const tryClean = cleanPath((dirClean ? dirClean + '/' : '') + tryName, false);
        if (!(await checkRemoteExists(conn, tryClean, listingCache))) {
            return { destPath: '/' + tryClean, fileName: tryName, skipped: false, renamed: true };
        }
    }
    throw httpError(409, `Too many duplicate files for "${baseName}".`);
}

async function stageRemoteTargets(conn, paths, localStageDir) {
    const isSftp = conn.type === 'sftp';
    const parentListingCache = new Map();
    let stagedCount = 0;

    for (const target of paths) {
        if (!target) continue;
        const cleanTarget = cleanPath(target, false);
        const srcPath = '/' + cleanTarget;
        const baseName = path.posix.basename(srcPath);
        if (!baseName || baseName === '.' || baseName === '..') continue;

        const localDest = path.join(localStageDir, baseName);
        const isDir = await checkIsDirectory(conn, srcPath, parentListingCache);

        if (isDir) {
            await fsp.mkdir(localDest, { recursive: true });
            if (isSftp) await conn.client.downloadDir(srcPath, localDest);
            else await conn.client.downloadToDir(localDest, srcPath);
            stagedCount++;
        } else {
            await fsp.mkdir(path.dirname(localDest), { recursive: true });
            if (isSftp) await conn.client.fastGet(srcPath, localDest);
            else await conn.client.downloadTo(localDest, srcPath);
            stagedCount++;
        }
    }

    return stagedCount;
}

async function recurseDeleteFTP(client, dirPath) {
    const list = await client.list(dirPath);
    for (const item of list) {
        if (item.name === '.' || item.name === '..') continue;
        const itemPath = path.posix.join(dirPath, item.name);
        if (item.isDirectory) {
            await recurseDeleteFTP(client, itemPath);
            await client.removeDir(itemPath);
        } else {
            await client.remove(itemPath);
        }
    }
}

async function appendRemoteEntryToArchive(conn, remoteClean, archiveName, archive, parentListingCache, abortState) {
    if (abortState.aborted) return;
    const remotePath = '/' + remoteClean;
    const isDir = await checkIsDirectory(conn, remotePath, parentListingCache);

    if (isDir) {
        let listing = [];
        try {
            listing = await conn.client.list(remotePath);
        } catch (err) {
            console.warn(`[Download Zip] Cannot list ${remotePath}: ${err.message}`);
            return;
        }
        const visible = listing.filter(i => i.name !== '.' && i.name !== '..');
        if (visible.length === 0) {
            archive.append('', { name: archiveName.replace(/\/+$/, '') + '/' });
            return;
        }
        for (const item of visible) {
            if (abortState.aborted) return;
            const childRemote = cleanPath(remoteClean + '/' + item.name, false);
            const childArchive = path.posix.join(archiveName, item.name);
            const childIsDir = conn.type === 'sftp' ? item.type === 'd' : Boolean(item.isDirectory);
            if (childIsDir) {
                await appendRemoteEntryToArchive(conn, childRemote, childArchive, archive, parentListingCache, abortState);
            } else {
                await streamSingleFileIntoArchive(conn, '/' + childRemote, childArchive, archive, abortState);
            }
        }
    } else {
        await streamSingleFileIntoArchive(conn, remotePath, archiveName, archive, abortState);
    }
}

async function streamSingleFileIntoArchive(conn, remotePath, archiveName, archive, abortState) {
    if (abortState.aborted) return;
    const ext = extractExtension(archiveName);
    const store = ALREADY_COMPRESSED_EXTS.has(ext);
    const pass = new PassThrough({ highWaterMark: 64 * 1024 });

    archive.append(pass, { name: archiveName, store });

    try {
        if (conn.type === 'sftp') {
            const readStream = conn.client.createReadStream(remotePath);
            await new Promise((resolve, reject) => {
                readStream.on('error', reject);
                pass.on('error', reject);
                pass.on('finish', resolve);
                readStream.pipe(pass);
            });
        } else {
            await conn.client.downloadTo(pass, remotePath);
            if (!pass.writableEnded) pass.end();
        }
    } catch (err) {
        pass.destroy(err);
        throw err;
    }
}

async function applyChmodRecursive(conn, remoteClean, modeStr, state) {
    if (state.count >= state.limit) throw httpError(400, `Recursive chmod stopped after ${state.limit} items.`);
    const rp = '/' + remoteClean;
    const modeOctal = parseInt(modeStr, 8);
    if (conn.type === 'sftp') {
        await conn.client.chmod(rp, modeOctal);
    } else {
        await conn.client.send(`SITE CHMOD ${modeStr} ${rp}`);
    }
    state.count++;

    const isDir = await checkIsDirectory(conn, rp, new Map());
    if (!isDir) return;

    const list = await conn.client.list(rp);
    for (const item of list) {
        if (item.name === '.' || item.name === '..') continue;
        const childClean = cleanPath(remoteClean + '/' + item.name, false);
        const childIsDir = conn.type === 'sftp' ? item.type === 'd' : Boolean(item.isDirectory);
        if (childIsDir) {
            await applyChmodRecursive(conn, childClean, modeStr, state);
        } else {
            if (state.count >= state.limit) throw httpError(400, `Recursive chmod stopped after ${state.limit} items.`);
            const childRp = '/' + childClean;
            if (conn.type === 'sftp') await conn.client.chmod(childRp, modeOctal);
            else await conn.client.send(`SITE CHMOD ${modeStr} ${childRp}`);
            state.count++;
        }
    }
}

// ==========================================
// CORE API ENDPOINTS
// ==========================================
app.get('/api/session-status', async (req, res) => {
    if (!req.session || !req.session.auth) {
        return res.json({ authenticated: false });
    }
    const now = Date.now();
    const lastAccess = req.session.lastAccess || now;
    const elapsed = now - lastAccess;

    if (elapsed > IDLE_TIMEOUT_MS) {
        await destroySessionAndConn(req.sessionID, req);
        res.clearCookie(COOKIE_NAME);
        return res.json({ authenticated: false, reason: 'timeout' });
    }

    const auth = req.session.auth;
    return res.json({
        authenticated: true,
        mode: auth.mode,
        exactMode: auth.exactMode || auth.mode,
        host: auth.host,
        port: auth.port,
        username: auth.username,
        label: auth.label || '',
        defaultDir: auth.defaultDir || '',
        hostFingerprint: auth.trustedHostKey || null,
        remainingMs: Math.max(0, IDLE_TIMEOUT_MS - elapsed),
        maxIdleMs: IDLE_TIMEOUT_MS
    });
});

// Active user heartbeat (frontend only sends when user actually interacted recently)
app.post('/api/heartbeat', requireAuth, (req, res) => {
    res.json({
        success: true,
        timestamp: Date.now(),
        remainingMs: IDLE_TIMEOUT_MS,
        maxIdleMs: IDLE_TIMEOUT_MS
    });
});

app.post('/api/logout', async (req, res) => {
    await destroySessionAndConn(req.sessionID, req);
    res.clearCookie(COOKIE_NAME);
    res.json({ success: true });
});

app.post('/api/login', loginLimiter, async (req, res) => {
    try {
        const body = req.body || {};
        const host = await validateRemoteHost(body.host);
        const { mode, exactMode } = normalizeProtocolMode(body.mode);
        const username = typeof body.username === 'string' ? body.username.trim() : '';
        if (!username) throw httpError(400, 'Username is required.');

        let port = body.port !== undefined && body.port !== '' ? parseInt(body.port, 10) : (mode === 'sftp' ? 22 : 21);
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
            throw httpError(400, 'Port must be between 1 and 65535.');
        }

        const label = typeof body.label === 'string' ? body.label.trim().slice(0, 80) : '';
        const defaultDir = body.defaultDir ? cleanPath(String(body.defaultDir), true) : '';
        const allowInsecureTls = Boolean(body.allowInsecureTls);
        const password = typeof body.password === 'string' ? body.password : '';
        const privateKey = typeof body.privateKey === 'string' ? body.privateKey : '';
        const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
        const trustedHostKey = typeof body.trustedHostKey === 'string' && body.trustedHostKey.trim()
            ? body.trustedHostKey.trim()
            : null;

        const candidateAuth = {
            mode,
            exactMode,
            host,
            port,
            username,
            password,
            privateKey: mode === 'sftp' ? privateKey : '',
            passphrase: mode === 'sftp' ? passphrase : '',
            allowInsecureTls,
            trustedHostKey,
            label,
            defaultDir
        };

        // Test and establish connection FIRST before mutating/regenerating session
        const conn = await createConnection(candidateAuth);
        if (conn.exactMode) candidateAuth.exactMode = conn.exactMode;
        if (conn.hostFingerprint) candidateAuth.trustedHostKey = conn.hostFingerprint;

        // Close any previous connection on this session ID
        const oldSId = req.sessionID;
        const oldConn = connectionPool.get(oldSId);
        if (oldConn) {
            connectionPool.delete(oldSId);
            await closeConnectionQuietly(oldConn);
        }

        // Regenerate session ID to prevent session fixation
        await new Promise((resolve, reject) => {
            req.session.regenerate((err) => {
                if (err) return reject(err);
                req.session.auth = candidateAuth;
                req.session.lastAccess = Date.now();
                req.session.save((saveErr) => saveErr ? reject(saveErr) : resolve());
            });
        });

        connectionPool.set(req.sessionID, conn);

        res.json({
            success: true,
            mode: candidateAuth.mode,
            exactMode: candidateAuth.exactMode || candidateAuth.mode,
            hostFingerprint: conn.hostFingerprint || null,
            defaultDir: candidateAuth.defaultDir,
            remainingMs: IDLE_TIMEOUT_MS,
            maxIdleMs: IDLE_TIMEOUT_MS
        });
    } catch (err) {
        sendError(res, err, 'Connection failed. Verify details.');
    }
});

// Directory listing with normalized metadata & permissions
app.get('/api/files', requireAuth, async (req, res) => {
    try {
        const reqDir = cleanPath(req.query.dir || '', true);
        const remotePath = reqDir ? `/${reqDir}` : '/';

        const list = await withClient(req, async (conn) => {
            const rawList = await conn.client.list(remotePath);
            return rawList
                .filter(i => i.name !== '.' && i.name !== '..')
                .map(i => {
                    const isDir = conn.type === 'sftp' ? i.type === 'd' : Boolean(i.isDirectory);
                    const { ext, category } = classifyFile(i.name, isDir);
                    const perms = formatPermissions(conn.type, i);
                    const rawSize = Number(i.size) || 0;
                    return {
                        name: i.name,
                        isDirectory: isDir,
                        size: isDir ? '-' : formatHumanSize(rawSize),
                        rawSize,
                        path: cleanPath((reqDir ? reqDir + '/' : '') + i.name, false),
                        ext,
                        category,
                        modifyTime: extractModifyTimeMs(i),
                        permissions: perms.octal,
                        permissionsStr: perms.text
                    };
                });
        });

        list.sort((a, b) => (a.isDirectory === b.isDirectory ? nameCollator.compare(a.name, b.name) : (a.isDirectory ? -1 : 1)));
        res.json({ currentDir: reqDir, files: list });
    } catch (err) {
        sendError(res, err, 'Failed to list directory.');
    }
});

// Read file directly into memory for text editor (no temp disk file)
app.get('/api/read', requireAuth, async (req, res) => {
    try {
        const filePath = cleanPath(req.query.file, false);
        const rp = '/' + filePath;

        const result = await withClient(req, async (conn) => {
            if (conn.type === 'sftp') {
                const stat = await conn.client.stat(rp);
                if (stat.isDirectory) throw httpError(400, 'Cannot open a directory in the editor.');
                if (stat.size > MAX_EDIT_SIZE_BYTES) {
                    throw httpError(413, `File exceeds ${MAX_EDIT_SIZE_MB}MB Editor limit. Please download it.`);
                }
                const buf = await conn.client.get(rp);
                const contentBuf = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
                return { content: contentBuf.toString('utf8'), size: contentBuf.length };
            } else {
                const size = await conn.client.size(rp);
                if (size > MAX_EDIT_SIZE_BYTES) {
                    throw httpError(413, `File exceeds ${MAX_EDIT_SIZE_MB}MB Editor limit. Please download it.`);
                }
                const collector = createMemoryCollector(MAX_EDIT_SIZE_BYTES);
                await conn.client.downloadTo(collector, rp);
                const buf = collector.getBuffer();
                return { content: buf.toString('utf8'), size: buf.length };
            }
        });

        res.json({ content: result.content, size: result.size, path: filePath });
    } catch (err) {
        sendError(res, err, 'Failed to read file.');
    }
});

// Create file directly from memory stream (real error reporting, no silent false-positives)
app.post('/api/create-file', requireAuth, largeJsonParser, async (req, res) => {
    try {
        const filePath = cleanPath(req.body && req.body.file, false);
        const rp = '/' + filePath;
        const initialContent = req.body.content !== undefined ? String(req.body.content) : '';
        const overwrite = Boolean(req.body.overwrite);
        const buf = Buffer.from(initialContent, 'utf8');

        if (buf.length > MAX_EDIT_SIZE_BYTES) {
            throw httpError(413, `Content exceeds ${MAX_EDIT_SIZE_MB}MB Editor limit.`);
        }

        await withClient(req, async (conn) => {
            if (!overwrite) {
                const exists = await checkRemoteExists(conn, filePath, new Map());
                if (exists) throw httpError(409, `A file or folder named "${path.posix.basename(filePath)}" already exists.`);
            }
            if (conn.type === 'sftp') {
                await conn.client.put(buf, rp);
            } else {
                await conn.client.uploadFrom(Readable.from([buf]), rp);
            }
        });

        res.json({ success: true, path: filePath, size: buf.length });
    } catch (err) {
        sendError(res, err, 'Failed to create file.');
    }
});

// Save file directly from memory stream (NO silent success on failure!)
app.post('/api/save', requireAuth, largeJsonParser, async (req, res) => {
    try {
        const filePath = cleanPath(req.body && req.body.file, false);
        const rp = '/' + filePath;
        const content = req.body.content !== undefined ? String(req.body.content) : '';
        const buf = Buffer.from(content, 'utf8');

        if (buf.length > MAX_EDIT_SIZE_BYTES) {
            throw httpError(413, `Content exceeds ${MAX_EDIT_SIZE_MB}MB Editor limit.`);
        }

        await withClient(req, async (conn) => {
            if (conn.type === 'sftp') {
                await conn.client.put(buf, rp);
            } else {
                await conn.client.uploadFrom(Readable.from([buf]), rp);
            }
        });

        res.json({ success: true, path: filePath, size: buf.length });
    } catch (err) {
        console.error('Save error:', err.message);
        sendError(res, err, 'Failed to save file.');
    }
});

// Atomic Rename
app.post('/api/rename', requireAuth, async (req, res) => {
    try {
        const oldClean = cleanPath(req.body && req.body.oldPath, false);
        const sanitizedNewName = sanitizePathSegment(req.body && req.body.newName);

        let newClean = oldClean;
        await withClient(req, async (conn) => {
            const src = '/' + oldClean;
            const parentDir = path.posix.dirname(src);
            const dst = path.posix.join(parentDir, sanitizedNewName);
            newClean = cleanPath(dst, false);
            if (src === dst) return;
            await conn.client.rename(src, dst);
        });

        res.json({ success: true, path: newClean, name: sanitizedNewName });
    } catch (err) {
        sendError(res, err, 'Failed to rename item.');
    }
});

// Create Directory
app.post('/api/mkdir', requireAuth, async (req, res) => {
    try {
        const dirClean = cleanPath(req.body && req.body.dir, false);
        const targetDir = '/' + dirClean;
        await withClient(req, async (conn) => {
            if (conn.type === 'sftp') await conn.client.mkdir(targetDir, true);
            else await conn.client.ensureDir(targetDir);
        });
        res.json({ success: true, path: dirClean });
    } catch (err) {
        sendError(res, err, 'Failed to create folder.');
    }
});

// Update Permissions (chmod)
app.post('/api/chmod', requireAuth, async (req, res) => {
    try {
        const targetClean = cleanPath(req.body && req.body.path, false);
        const modeRaw = String(req.body && req.body.mode || '').trim();
        const recursive = Boolean(req.body && req.body.recursive);

        if (!/^[0-7]{3,4}$/.test(modeRaw)) {
            throw httpError(400, 'Permissions must be a 3- or 4-digit octal value (e.g. 644 or 755).');
        }
        const modeStr = modeRaw.length === 4 && modeRaw.startsWith('0') ? modeRaw.slice(1) : modeRaw;

        const state = { count: 0, limit: 1000 };
        await withClient(req, async (conn) => {
            if (recursive) {
                await applyChmodRecursive(conn, targetClean, modeStr, state);
            } else {
                const rp = '/' + targetClean;
                if (conn.type === 'sftp') {
                    await conn.client.chmod(rp, parseInt(modeStr, 8));
                } else {
                    await conn.client.send(`SITE CHMOD ${modeStr} ${rp}`);
                }
                state.count = 1;
            }
        });

        res.json({ success: true, mode: modeStr, updated: state.count });
    } catch (err) {
        sendError(res, err, 'Failed to update permissions. The remote server may not support chmod.');
    }
});

// Multipart Upload (supports folder uploads via relativePaths, conflict handling & bounded SFTP concurrency)
function handleUploadMiddleware(req, res, next) {
    upload.array('files')(req, res, (err) => {
        if (!err) return next();
        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(413).json({ error: `File exceeds ${MAX_UPLOAD_FILE_MB}MB upload limit.` });
            }
            if (err.code === 'LIMIT_FILE_COUNT') {
                return res.status(400).json({ error: `Too many files at once (max ${MAX_UPLOAD_FILES}).` });
            }
            return res.status(400).json({ error: err.message });
        }
        return next(err);
    });
}

app.post('/api/upload', requireAuth, handleUploadMiddleware, async (req, res) => {
    const files = Array.isArray(req.files) ? req.files : [];
    try {
        if (files.length === 0) throw httpError(400, 'No files received.');
        const baseDir = cleanPath((req.body && req.body.dir) || '', true);
        const conflictMode = (req.body && req.body.conflictMode) || 'overwrite';

        let relativePaths = [];
        if (req.body && req.body.relativePaths) {
            try {
                const parsed = JSON.parse(req.body.relativePaths);
                if (Array.isArray(parsed)) relativePaths = parsed;
            } catch { }
        }

        const results = { uploaded: [], renamed: [], skipped: [] };

        await withClient(req, async (conn) => {
            const listingCache = new Map();
            const ensuredDirs = new Set();

            const prepared = files.map((file, idx) => {
                const rawRel = typeof relativePaths[idx] === 'string' ? relativePaths[idx] : '';
                let subDir = '';
                let fileName = '';
                if (rawRel) {
                    const cleanedRel = cleanPath(rawRel, false);
                    const relDir = path.posix.dirname(cleanedRel);
                    subDir = relDir === '.' ? '' : relDir;
                    fileName = sanitizePathSegment(path.posix.basename(cleanedRel));
                } else {
                    fileName = sanitizePathSegment(file.originalname);
                }
                const targetDirClean = cleanPath((baseDir ? baseDir + '/' : '') + subDir, true);
                return { file, targetDirClean, fileName };
            });

            // Ensure target subdirectories exist once per unique dir
            for (const item of prepared) {
                if (item.targetDirClean && !ensuredDirs.has(item.targetDirClean)) {
                    const dirRp = '/' + item.targetDirClean;
                    if (conn.type === 'sftp') await conn.client.mkdir(dirRp, true);
                    else await conn.client.ensureDir(dirRp);
                    ensuredDirs.add(item.targetDirClean);
                }
            }

            // Resolve conflicts sequentially (cheap & avoids racing rename numbering)
            const tasks = [];
            for (const item of prepared) {
                const resolved = await resolveConflictDest(conn, item.targetDirClean, item.fileName, conflictMode, listingCache);
                if (resolved.skipped) {
                    results.skipped.push(item.fileName);
                    await unlinkSafe(item.file.path);
                    continue;
                }
                if (resolved.renamed) results.renamed.push(resolved.fileName);
                tasks.push({ file: item.file, destPath: resolved.destPath, fileName: resolved.fileName });
            }

            if (conn.type === 'sftp' && tasks.length > 1) {
                // Bounded concurrent uploads over multiplexed SSH channels
                let cursor = 0;
                const workerCount = Math.min(SFTP_UPLOAD_CONCURRENCY, tasks.length);
                const workers = Array.from({ length: workerCount }, async () => {
                    while (cursor < tasks.length) {
                        const job = tasks[cursor++];
                        try {
                            await conn.client.fastPut(job.file.path, job.destPath);
                            results.uploaded.push(job.fileName);
                        } finally {
                            await unlinkSafe(job.file.path);
                        }
                    }
                });
                await Promise.all(workers);
            } else {
                for (const job of tasks) {
                    try {
                        if (conn.type === 'sftp') await conn.client.fastPut(job.file.path, job.destPath);
                        else await conn.client.uploadFrom(job.file.path, job.destPath);
                        results.uploaded.push(job.fileName);
                    } finally {
                        await unlinkSafe(job.file.path);
                    }
                }
            }
        });

        res.json({ success: true, ...results });
    } catch (err) {
        await Promise.allSettled(files.map(f => unlinkSafe(f.path)));
        sendError(res, err, 'Upload failed.');
    }
});

// Delete files / folders (no swallowed SFTP errors!)
app.post('/api/delete', requireAuth, async (req, res) => {
    try {
        const paths = req.body && req.body.paths;
        if (!isValidPathsArray(paths)) throw httpError(400, 'Please provide a non-empty array of paths.');

        const cleaned = paths.map(p => cleanPath(p, false));

        await withClient(req, async (conn) => {
            for (const target of cleaned) {
                const rp = '/' + target;
                if (conn.type === 'sftp') {
                    const stat = await conn.client.stat(rp);
                    if (stat.isDirectory) await conn.client.rmdir(rp, true);
                    else await conn.client.delete(rp);
                } else {
                    const isDir = await checkIsDirectory(conn, rp, new Map());
                    if (isDir) {
                        await recurseDeleteFTP(conn.client, rp);
                        await conn.client.removeDir(rp);
                    } else {
                        await conn.client.remove(rp);
                    }
                }
            }
        });

        res.json({ success: true, deleted: cleaned.length });
    } catch (err) {
        sendError(res, err, 'Failed to delete selected items.');
    }
});

// Move files / folders with self-nesting guard & conflict handling
app.post('/api/move', requireAuth, async (req, res) => {
    try {
        const paths = req.body && req.body.paths;
        if (!isValidPathsArray(paths)) throw httpError(400, 'Please provide a non-empty array of paths.');

        const destDir = cleanPath((req.body && req.body.destDir) || '', true);
        const conflictMode = (req.body && req.body.conflictMode) || 'overwrite';
        const results = { moved: [], renamed: [], skipped: [] };

        await withClient(req, async (conn) => {
            const listingCache = new Map();
            for (const rawTarget of paths) {
                const srcClean = cleanPath(rawTarget, false);
                const src = '/' + srcClean;
                const baseName = path.posix.basename(src);
                const srcParent = path.posix.dirname(srcClean);
                const normalizedParent = srcParent === '.' ? '' : srcParent;

                if (normalizedParent === destDir) {
                    results.skipped.push(baseName);
                    continue;
                }
                if (await checkIsDirectory(conn, src, listingCache) && isSubPathOrSame(srcClean, destDir)) {
                    throw httpError(400, `Cannot move folder "${baseName}" into itself or one of its subfolders.`);
                }

                const resolved = await resolveConflictDest(conn, destDir, baseName, conflictMode, listingCache);
                if (resolved.skipped) {
                    results.skipped.push(baseName);
                    continue;
                }
                if (resolved.renamed) results.renamed.push(resolved.fileName);

                await conn.client.rename(src, resolved.destPath);
                results.moved.push(resolved.fileName);
            }
        });

        res.json({ success: true, ...results });
    } catch (err) {
        sendError(res, err, 'Failed to move items.');
    }
});

// Copy files / folders with self-nesting guard & conflict handling
app.post('/api/copy', requireAuth, async (req, res) => {
    try {
        const paths = req.body && req.body.paths;
        if (!isValidPathsArray(paths)) throw httpError(400, 'Please provide a non-empty array of paths.');

        const destDir = cleanPath((req.body && req.body.destDir) || '', true);
        const conflictMode = (req.body && req.body.conflictMode) || 'rename';
        const results = { copied: [], renamed: [], skipped: [] };

        await withClient(req, async (conn) => {
            const isSftp = conn.type === 'sftp';
            const listingCache = new Map();

            for (const rawTarget of paths) {
                const srcClean = cleanPath(rawTarget, false);
                const srcPath = '/' + srcClean;
                const baseName = path.posix.basename(srcPath);
                const isDir = await checkIsDirectory(conn, srcPath, listingCache);

                if (isDir && isSubPathOrSame(srcClean, destDir)) {
                    throw httpError(400, `Cannot copy folder "${baseName}" into itself or one of its subfolders.`);
                }

                const resolved = await resolveConflictDest(conn, destDir, baseName, conflictMode, listingCache);
                if (resolved.skipped) {
                    results.skipped.push(baseName);
                    continue;
                }
                if (resolved.renamed) results.renamed.push(resolved.fileName);

                const tmp = path.join(uploadsDir, `cp_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`);
                try {
                    if (isDir) {
                        await fsp.mkdir(tmp, { recursive: true });
                        if (isSftp) {
                            await conn.client.downloadDir(srcPath, tmp);
                            await conn.client.uploadDir(tmp, resolved.destPath);
                        } else {
                            await conn.client.downloadToDir(tmp, srcPath);
                            await conn.client.ensureDir(resolved.destPath);
                            await conn.client.uploadFromDir(tmp, resolved.destPath);
                        }
                    } else {
                        if (isSftp) {
                            await conn.client.fastGet(srcPath, tmp);
                            await conn.client.fastPut(tmp, resolved.destPath);
                        } else {
                            await conn.client.downloadTo(tmp, srcPath);
                            await conn.client.uploadFrom(tmp, resolved.destPath);
                        }
                    }
                    results.copied.push(resolved.fileName);
                } finally {
                    await rmSafe(tmp);
                }
            }
        });

        res.json({ success: true, ...results });
    } catch (err) {
        sendError(res, err, 'Failed to copy items.');
    }
});

// Recursive Remote Search
app.post('/api/search', requireAuth, async (req, res) => {
    try {
        const startDir = cleanPath((req.body && req.body.dir) || '', true);
        const query = typeof (req.body && req.body.query) === 'string' ? req.body.query.trim().toLowerCase() : '';
        if (!query) throw httpError(400, 'Search query is required.');

        const maxDepth = Math.max(1, Math.min(10, parseInt(req.body.maxDepth, 10) || 5));
        const maxResults = Math.max(1, Math.min(500, parseInt(req.body.maxResults, 10) || 200));
        const maxVisitedDirs = 300;

        let aborted = false;
        res.on('close', () => { if (!res.writableEnded) aborted = true; });

        const payload = await withClient(req, async (conn) => {
            const results = [];
            const queue = [{ dir: startDir, depth: 0 }];
            let visited = 0;
            let truncated = false;

            while (queue.length > 0 && !aborted) {
                if (visited >= maxVisitedDirs || results.length >= maxResults) {
                    truncated = true;
                    break;
                }
                const { dir, depth } = queue.shift();
                visited++;

                let listing = [];
                try {
                    listing = await conn.client.list(dir ? '/' + dir : '/');
                } catch {
                    continue;
                }

                for (const i of listing) {
                    if (i.name === '.' || i.name === '..') continue;
                    const isDir = conn.type === 'sftp' ? i.type === 'd' : Boolean(i.isDirectory);
                    const fullPath = cleanPath((dir ? dir + '/' : '') + i.name, false);

                    if (i.name.toLowerCase().includes(query)) {
                        const { ext, category } = classifyFile(i.name, isDir);
                        const perms = formatPermissions(conn.type, i);
                        const rawSize = Number(i.size) || 0;
                        results.push({
                            name: i.name,
                            isDirectory: isDir,
                            size: isDir ? '-' : formatHumanSize(rawSize),
                            rawSize,
                            path: fullPath,
                            parentDir: dir,
                            ext,
                            category,
                            modifyTime: extractModifyTimeMs(i),
                            permissions: perms.octal,
                            permissionsStr: perms.text
                        });
                        if (results.length >= maxResults) {
                            truncated = true;
                            break;
                        }
                    }

                    if (isDir && depth < maxDepth) {
                        queue.push({ dir: fullPath, depth: depth + 1 });
                    }
                }
            }

            return { results, truncated, visitedDirs: visited };
        });

        if (!res.writableEnded) res.json(payload);
    } catch (err) {
        if (!res.headersSent) sendError(res, err, 'Search failed.');
    }
});

// Zip files on remote server (faster compression level 6 + store already-compressed assets)
app.post('/api/zip', requireAuth, async (req, res) => {
    let tmpDir = null;
    let tmpZipFile = null;
    try {
        const zipName = sanitizeZipName(req.body && req.body.zipName);
        const currentDir = cleanPath((req.body && req.body.currentDir) || '', true);
        const zipRemotePath = '/' + cleanPath((currentDir ? currentDir + '/' : '') + zipName, false);
        const rawPaths = Array.isArray(req.body && req.body.paths) ? req.body.paths : [];
        if (rawPaths.length === 0) throw httpError(400, 'No files or folders selected for archiving.');
        const paths = rawPaths.map(p => cleanPath(p, false));

        const suffix = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
        tmpDir = path.join(uploadsDir, `zip_stage_${suffix}`);
        tmpZipFile = path.join(uploadsDir, `zipped_${suffix}.zip`);
        await fsp.mkdir(tmpDir, { recursive: true });

        await withClient(req, async (conn) => {
            const staged = await stageRemoteTargets(conn, paths, tmpDir);
            const entries = await fsp.readdir(tmpDir);
            if (staged === 0 || entries.length === 0) {
                throw httpError(400, 'None of the selected items could be retrieved to create the zip archive.');
            }

            await new Promise((resolve, reject) => {
                const output = fs.createWriteStream(tmpZipFile, { highWaterMark: 64 * 1024 });
                const archive = archiver('zip', { zlib: { level: 6 }, statConcurrency: 4 });
                output.on('close', resolve);
                output.on('error', reject);
                archive.on('error', reject);
                archive.pipe(output);

                async function walk(dirPath, relPrefix) {
                    const list = await fsp.readdir(dirPath, { withFileTypes: true });
                    for (const dirent of list) {
                        const full = path.join(dirPath, dirent.name);
                        const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
                        if (dirent.isDirectory()) {
                            await walk(full, rel);
                        } else {
                            const store = ALREADY_COMPRESSED_EXTS.has(extractExtension(dirent.name));
                            archive.file(full, { name: rel, store });
                        }
                    }
                }

                walk(tmpDir, '')
                    .then(() => archive.finalize())
                    .catch(reject);
            });

            if (conn.type === 'sftp') await conn.client.fastPut(tmpZipFile, zipRemotePath);
            else await conn.client.uploadFrom(tmpZipFile, zipRemotePath);
        });

        res.json({ success: true, zipName, remotePath: zipRemotePath });
    } catch (err) {
        console.error('Zip archive error:', err.message);
        sendError(res, err, 'Failed to create zip archive.');
    } finally {
        await Promise.allSettled([rmSafe(tmpDir), unlinkSafe(tmpZipFile)]);
    }
});

// Extract zip archive with zip-bomb & symlink protection
app.post('/api/unzip', requireAuth, async (req, res) => {
    let tmpZipFile = null;
    let tmpExtDir = null;
    try {
        const zipClean = cleanPath(req.body && req.body.zipPath, false);
        const fallbackParent = path.posix.dirname(zipClean);
        const destClean = req.body && req.body.destDir !== undefined
            ? cleanPath(req.body.destDir, true)
            : (fallbackParent === '.' ? '' : fallbackParent);

        const targetZip = '/' + zipClean;
        const extractDir = destClean ? '/' + destClean : '/';

        const suffix = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
        tmpZipFile = path.join(uploadsDir, `dl_zip_${suffix}.zip`);
        tmpExtDir = path.join(uploadsDir, `ext_${suffix}`);
        await fsp.mkdir(tmpExtDir, { recursive: true });

        await withClient(req, async (conn) => {
            const isSftp = conn.type === 'sftp';
            if (isSftp) await conn.client.fastGet(targetZip, tmpZipFile);
            else await conn.client.downloadTo(tmpZipFile, targetZip);

            let entryCount = 0;
            let totalBytes = 0;

            await extractZip(tmpZipFile, {
                dir: tmpExtDir,
                onEntry: (entry) => {
                    entryCount++;
                    if (entryCount > MAX_UNZIP_ENTRIES) {
                        throw httpError(400, `Archive exceeds maximum entry limit (${MAX_UNZIP_ENTRIES}).`);
                    }
                    const entryName = String(entry.fileName || '');
                    if (entryName.includes('\0') || path.isAbsolute(entryName) || entryName.replace(/\\/g, '/').split('/').includes('..')) {
                        throw httpError(400, `Unsafe path inside archive: ${entryName}`);
                    }
                    // Block symlink entries inside archives to prevent symlink escape attacks
                    const mode = (entry.externalFileAttributes >> 16) & 0xFFFF;
                    if ((mode & 0xF000) === 0xA000) {
                        throw httpError(400, `Archive contains a disallowed symbolic link: ${entryName}`);
                    }
                    totalBytes += Number(entry.uncompressedSize) || 0;
                    if (totalBytes > MAX_UNZIP_BYTES) {
                        throw httpError(400, `Archive uncompressed size exceeds limit (${Math.round(MAX_UNZIP_BYTES / (1024 * 1024))}MB).`);
                    }
                }
            });

            if (isSftp) {
                await conn.client.uploadDir(tmpExtDir, extractDir);
            } else {
                await conn.client.ensureDir(extractDir);
                await conn.client.uploadFromDir(tmpExtDir, extractDir);
            }
        });

        res.json({ success: true });
    } catch (err) {
        console.error('Unzip error:', err.message);
        sendError(res, err, 'Failed to extract archive.');
    } finally {
        await Promise.allSettled([unlinkSafe(tmpZipFile), rmSafe(tmpExtDir)]);
    }
});

// Stream Media with HTTP Range (206 Partial Content), MIME allowlist & nosniff
app.get('/api/stream', requireAuth, async (req, res) => {
    try {
        const fileClean = cleanPath(req.query.file, false);
        const ext = extractExtension(fileClean);
        if (!MEDIA_EXTS.has(ext)) {
            return res.status(415).send('Unsupported media type for streaming.');
        }

        const remotePath = '/' + fileClean;
        const mime = MEDIA_MIME_MAP[ext] || 'application/octet-stream';
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Accept-Ranges', 'bytes');

        const auth = req.session.auth;
        const conn = await getActiveClient(req);

        if (conn.type === 'sftp') {
            // Direct zero-disk Range streaming over SSH2 multiplexed read channel
            const stat = await runExclusive(conn, async c => c.client.stat(remotePath));
            const totalSize = stat.size;
            if (totalSize === 0) {
                res.setHeader('Content-Type', mime);
                res.setHeader('Content-Length', '0');
                return res.end();
            }

            const range = parseByteRange(req.headers.range, totalSize);
            if (range === 'invalid') {
                res.setHeader('Content-Range', `bytes */${totalSize}`);
                return res.status(416).end();
            }

            res.setHeader('Content-Type', mime);
            const streamOpts = {};
            if (range) {
                res.status(206);
                res.setHeader('Content-Range', `bytes ${range.start}-${range.end}/${totalSize}`);
                res.setHeader('Content-Length', String(range.end - range.start + 1));
                streamOpts.start = range.start;
                streamOpts.end = range.end;
            } else {
                res.setHeader('Content-Length', String(totalSize));
            }

            conn.activeCount++;
            conn.lastActivity = Date.now();
            const stream = conn.client.createReadStream(remotePath, streamOpts);
            let released = false;
            const release = () => {
                if (released) return;
                released = true;
                conn.activeCount = Math.max(0, conn.activeCount - 1);
                conn.lastActivity = Date.now();
            };

            res.on('close', () => {
                stream.destroy();
                release();
            });
            stream.on('end', release);
            stream.on('error', (err) => {
                release();
                if (!res.headersSent) res.status(500).send(err.message);
                else res.destroy();
            });
            stream.pipe(res);
            return;
        }

        // FTP: cache per-session hashed file so scrubbing/Range requests are instant after initial fetch
        const sPrefix = crypto.createHash('sha256').update(req.sessionID + ':').digest('hex').slice(0, 12);
        const fHash = crypto.createHash('sha256').update(`${auth.host}:${auth.username}:${remotePath}`).digest('hex').slice(0, 24);
        const cachePath = path.join(streamCacheDir, `${sPrefix}_${fHash}.${ext}`);

        let cachedExists = false;
        try {
            const st = await fsp.stat(cachePath);
            cachedExists = st.size >= 0 && (Date.now() - st.mtimeMs < STREAM_CACHE_TTL_MS);
        } catch { }

        if (!cachedExists) {
            let downloadPromise = streamCacheInFlight.get(cachePath);
            if (!downloadPromise) {
                downloadPromise = runExclusive(conn, async (c) => {
                    const tmpPart = `${cachePath}.part_${crypto.randomBytes(3).toString('hex')}`;
                    try {
                        await c.client.downloadTo(tmpPart, remotePath);
                        await fsp.rename(tmpPart, cachePath);
                    } catch (err) {
                        await unlinkSafe(tmpPart);
                        throw err;
                    }
                }).finally(() => {
                    streamCacheInFlight.delete(cachePath);
                });
                streamCacheInFlight.set(cachePath, downloadPromise);
            }
            await downloadPromise;
        }

        res.setHeader('Content-Type', mime);
        res.sendFile(cachePath, (err) => {
            if (err && !res.headersSent) res.status(500).send('Failed to stream media.');
        });
    } catch (err) {
        if (!res.headersSent) {
            res.status(err.status || 500).send(err.message || 'Streaming error.');
        }
    }
});

// Download Single File or Live-Streamed Zip (starts downloading immediately!)
app.get('/api/download', requireAuth, async (req, res) => {
    try {
        const target = typeof req.query.path === 'string' ? req.query.path : '';
        const isSingle = req.query.single === 'true';
        if (!target) return res.status(400).send('No download target specified.');

        const paths = target.split(',').map(p => p.trim()).filter(Boolean).map(p => cleanPath(p, false));
        if (paths.length === 0) return res.status(400).send('Invalid target path.');

        let aborted = false;
        res.on('close', () => {
            if (!res.writableEnded) aborted = true;
        });

        await withClient(req, async (conn) => {
            const isSftp = conn.type === 'sftp';
            const parentListingCache = new Map();

            if (isSingle && paths.length === 1) {
                const srcPath = '/' + paths[0];
                const baseName = path.posix.basename(srcPath);
                const isDir = await checkIsDirectory(conn, srcPath, parentListingCache);

                if (!isDir) {
                    res.setHeader('X-Content-Type-Options', 'nosniff');
                    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(baseName)}`);
                    if (isSftp) {
                        const stream = conn.client.createReadStream(srcPath);
                        res.on('close', () => stream.destroy());
                        await new Promise((resolve, reject) => {
                            stream.on('end', resolve);
                            stream.on('error', reject);
                            res.on('error', reject);
                            stream.pipe(res);
                        });
                    } else {
                        await conn.client.downloadTo(res, srcPath);
                    }
                    return;
                }
            }

            const downloadZipName = paths.length === 1
                ? `${path.posix.basename(paths[0]) || 'archive'}.zip`
                : `archive_${paths.length}_items.zip`;

            res.setHeader('Content-Type', 'application/zip');
            res.setHeader('X-Content-Type-Options', 'nosniff');
            res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(downloadZipName)}`);

            const archive = archiver('zip', { zlib: { level: 5 }, statConcurrency: 4 });
            const abortState = { aborted };
            const onResClose = () => {
                if (!res.writableEnded) {
                    abortState.aborted = true;
                    archive.abort();
                }
            };
            res.on('close', onResClose);

            const finishPromise = new Promise((resolve, reject) => {
                res.on('finish', resolve);
                res.on('close', resolve);
                archive.on('error', reject);
            });
            finishPromise.catch(() => { });

            archive.pipe(res);

            for (const itemClean of paths) {
                if (abortState.aborted) break;
                const baseName = path.posix.basename(itemClean);
                await appendRemoteEntryToArchive(conn, itemClean, baseName, archive, parentListingCache, abortState);
            }

            if (!abortState.aborted) {
                await archive.finalize();
            }
            await finishPromise;
        });
    } catch (err) {
        console.error('Download error:', err.message);
        if (!res.headersSent) res.status(err.status || 500).send(err.message || 'Download failed.');
        else res.destroy();
    }
});

// Express JSON error fallback
app.use((err, req, res, next) => {
    if (err && err.type === 'entity.too.large') {
        return res.status(413).json({ error: 'Request payload too large.' });
    }
    if (err && err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.status(400).json({ error: 'Invalid JSON payload.' });
    }
    console.error('[Express Error]', err && err.stack ? err.stack : err);
    if (!res.headersSent) {
        return res.status(err && err.status ? err.status : 500).json({ error: (err && err.message) || 'Internal server error.' });
    }
    next(err);
});

app.listen(PORT, () => console.log(`FTPManager Pro running on port ${PORT}`));

process.on('unhandledRejection', (reason) => {
    console.error('[UNHANDLED REJECTION]', reason && reason.stack ? reason.stack : reason);
});
process.on('uncaughtException', (err) => {
    console.error('[UNCAUGHT EXCEPTION]', err && err.stack ? err.stack : err);
    // Fatal unknown state: exit gracefully only if non-socket error isn't recoverable
    if (err && ['ECONNRESET', 'EPIPE', 'ETIMEDOUT'].includes(err.code)) return;
    process.exit(1);
});
