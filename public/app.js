(() => {
    'use strict';

    // ==========================================
    // CONSTANTS & CLASSIFICATION
    // ==========================================
    const CSRF_HEADER = { 'X-Requested-With': 'FTPManager' };
    const ACE_BASE = 'https://cdnjs.cloudflare.com/ajax/libs/ace/1.36.2';
    const CRYPTO_JS_CDN = 'https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.1.1/crypto-js.min.js';
    const DIR_CACHE_TTL_MS = 15 * 1000;
    const PBKDF2_ITERATIONS = 310000;
    const DEFAULT_IDLE_MS = 15 * 60 * 1000;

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
    const IMAGE_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp', 'avif']);
    const CODE_EXTS = new Set(['js', 'mjs', 'ts', 'jsx', 'tsx', 'php', 'py', 'html', 'htm', 'css', 'scss', 'json', 'sql', 'sh', 'go', 'rs', 'java', 'c', 'cpp']);

    const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

    // ==========================================
    // APPLICATION STATE
    // ==========================================
    let currentDir = '';
    let allCurrentFiles = [];
    let visibleFiles = [];
    let isSearchMode = false;
    let activeSearchQuery = '';
    let searchAbortController = null;
    const dirCache = new Map();

    let sortState = { field: 'name', dir: 'asc' };
    let viewMode = localStorage.getItem('ftp_view_mode') === 'grid' ? 'grid' : 'list';
    let typeFilter = 'all';
    let showHidden = localStorage.getItem('ftp_show_hidden') !== 'false';
    let activeServerKey = 'default';
    let bookmarksMap = {};
    try { bookmarksMap = JSON.parse(localStorage.getItem('ftp_bookmarks_v1') || '{}') || {}; } catch { bookmarksMap = {}; }
    let selectedPaths = new Set();
    let draggedPath = null;
    let batchRenameTargets = [];
    let mediaList = [];
    let mediaIndex = -1;
    let editorTabSize = parseInt(localStorage.getItem('ftp_editor_tab_size'), 10) === 2 ? 2 : 4;

    let vaultKey = '';
    let savedProfiles = [];
    let editingProfileIndex = null;
    let editingResetHostKey = false;
    let pendingHostKeyRetry = null;

    let sessionMaxIdleMs = DEFAULT_IDLE_MS;
    let sessionExpiresAt = 0;
    let lastUserActivityAt = Date.now();
    let heartbeatInterval = null;
    let countdownInterval = null;

    let activeRenameTarget = '';
    let createType = 'file';
    let activeZipTargets = null;
    let activeChmodTarget = null;
    let activePropItem = null;
    let appClipboard = null; // { action: 'copy'|'move', paths: [...], sourceDir: '' }
    let pickerCurrentDir = '';
    let pickerSelectedDir = '';

    let currentTheme = localStorage.getItem('ftp_theme') || 'auto';
    let editorFontSize = parseInt(localStorage.getItem('ftp_editor_font_size'), 10) || 14;
    let isWordWrap = localStorage.getItem('ftp_editor_wrap') === 'true';

    // Lazy-loaded Ace state & multi-tab store
    let aceInstance = null;
    let aceLoadPromise = null;
    let cryptoJsLoadPromise = null;
    const editorTabs = []; // [{ path, name, session, sizeBytes, modeLabel, isDirty }]
    let activeTabPath = null;

    // ==========================================
    // SAFE DOM & FORMATTING HELPERS
    // ==========================================
    const $ = (id) => document.getElementById(id);

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getExt(name) {
        if (!name) return '';
        const lower = name.toLowerCase();
        if (lower.startsWith('.') && lower.indexOf('.', 1) === -1) return lower.slice(1);
        const idx = lower.lastIndexOf('.');
        return idx > 0 ? lower.slice(idx + 1) : '';
    }

    function isTextFile(name, category) {
        if (category === 'text') return true;
        const lower = (name || '').toLowerCase();
        const ext = getExt(lower);
        return TEXT_BASENAMES.has(lower) || TEXT_EXTS.has(ext) || lower.includes('.env.') || ext === '';
    }

    function formatHumanSize(bytes) {
        if (!Number.isFinite(bytes) || bytes < 0) return '-';
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
        return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    }

    function formatDate(ms) {
        if (!ms) return '-';
        const d = new Date(ms);
        if (Number.isNaN(d.getTime())) return '-';
        const pad = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }

    function getFileIcon(f) {
        if (f.isDirectory) return '📁';
        const ext = f.ext || getExt(f.name);
        if (MEDIA_EXTS.has(ext)) {
            if (['mp4', 'webm', 'ogv', 'mov', 'm4v'].includes(ext)) return '🎬';
            if (['mp3', 'wav', 'flac', 'aac', 'm4a', 'ogg', 'oga', 'opus'].includes(ext)) return '🎵';
            return '🖼️';
        }
        if (ARCHIVE_EXTS.has(ext)) return '🗜️';
        if (CODE_EXTS.has(ext)) return '💻';
        return '📄';
    }

    function getProtocolLabel(profile) {
        const m = (profile.mode || 'ftp-auto').toLowerCase();
        if (m === 'sftp') return 'SFTP';
        if (m === 'ftps') return 'FTPS';
        if (m === 'ftp-plain') return 'FTP';
        if (profile.exactMode === 'ftps') return 'FTPS';
        if (profile.exactMode === 'ftp') return 'FTP';
        return 'AUTO';
    }

    function normalizeFormMode(profile) {
        const m = (profile.mode || 'ftp-auto').toLowerCase();
        if (m === 'sftp' || m === 'ftps' || m === 'ftp-plain' || m === 'ftp-auto') return m;
        if (m === 'ftp') return 'ftp-auto';
        return 'ftp-auto';
    }

    function debounce(fn, delay) {
        let timer;
        return (...args) => {
            clearTimeout(timer);
            timer = setTimeout(() => fn(...args), delay);
        };
    }

    function loadScriptOnce(url) {
        return new Promise((resolve, reject) => {
            const existing = document.querySelector(`script[src="${url}"]`);
            if (existing && existing.dataset.loaded === 'true') return resolve();
            if (existing) {
                existing.addEventListener('load', resolve, { once: true });
                existing.addEventListener('error', () => reject(new Error(`Failed to load ${url}`)), { once: true });
                return;
            }
            const s = document.createElement('script');
            s.src = url;
            s.crossOrigin = 'anonymous';
            s.async = false;
            s.addEventListener('load', () => {
                s.dataset.loaded = 'true';
                resolve();
            }, { once: true });
            s.addEventListener('error', () => reject(new Error(`Failed to load ${url}`)), { once: true });
            document.head.appendChild(s);
        });
    }

    async function copyTextToClipboard(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
            return;
        }
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
    }

    // ==========================================
    // TOAST, CONFIRM, MODALS & TASK PANEL
    // ==========================================
    const Toast = {
        show(message, type = 'info', duration = 3600) {
            const container = $('toast-container');
            const toast = document.createElement('div');
            toast.className = `toast ${type}`;

            const iconMap = { success: '✅', error: '❌', warning: '⚠️', info: 'ℹ️' };
            const iconSpan = document.createElement('span');
            iconSpan.className = 'toast-icon';
            iconSpan.textContent = iconMap[type] || 'ℹ️';

            const contentDiv = document.createElement('div');
            contentDiv.className = 'toast-content';
            contentDiv.textContent = String(message ?? '');

            const closeBtn = document.createElement('button');
            closeBtn.type = 'button';
            closeBtn.className = 'toast-close';
            closeBtn.textContent = '✕';
            closeBtn.addEventListener('click', () => toast.remove());

            toast.append(iconSpan, contentDiv, closeBtn);
            container.appendChild(toast);

            setTimeout(() => {
                toast.style.opacity = '0';
                toast.style.transform = 'translateX(20px)';
                setTimeout(() => toast.remove(), 250);
            }, duration);
        }
    };

    function confirmDialog({ title = 'Confirmation', message = 'Are you sure?', confirmText = 'Confirm', cancelText = 'Cancel', danger = false }) {
        return new Promise((resolve) => {
            const modal = $('modal-confirm');
            $('confirm-modal-title').textContent = title;
            $('confirm-modal-message').textContent = message;

            const okBtn = $('confirm-ok-btn');
            const cancelBtn = $('confirm-cancel-btn');
            okBtn.textContent = confirmText;
            okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
            cancelBtn.textContent = cancelText;

            const finish = (val) => {
                modal.classList.remove('active');
                okBtn.onclick = null;
                cancelBtn.onclick = null;
                resolve(val);
            };
            okBtn.onclick = () => finish(true);
            cancelBtn.onclick = () => finish(false);
            modal.classList.add('active');
        });
    }

    const TaskManager = {
        counter: 0,
        add(title, { hasProgress = false, onCancel = null } = {}) {
            const id = `task_${++this.counter}`;
            $('task-panel').style.display = 'flex';

            const entry = document.createElement('div');
            entry.className = 'task-entry';
            entry.id = id;

            const top = document.createElement('div');
            top.className = 'task-top';

            const titleEl = document.createElement('span');
            titleEl.className = 'task-title';
            titleEl.textContent = title;
            titleEl.title = title;

            const right = document.createElement('div');
            right.style.display = 'flex';
            right.style.alignItems = 'center';
            right.style.gap = '6px';

            if (onCancel) {
                const cancelBtn = document.createElement('button');
                cancelBtn.type = 'button';
                cancelBtn.className = 'task-cancel-btn';
                cancelBtn.textContent = 'Cancel';
                cancelBtn.addEventListener('click', () => {
                    cancelBtn.disabled = true;
                    onCancel();
                });
                right.appendChild(cancelBtn);
            }

            const badge = document.createElement('div');
            badge.className = 'task-status-badge';
            const spin = document.createElement('div');
            spin.className = 'spinner';
            spin.style.width = '14px';
            spin.style.height = '14px';
            badge.appendChild(spin);
            right.appendChild(badge);

            top.append(titleEl, right);
            entry.appendChild(top);

            if (hasProgress) {
                const bar = document.createElement('div');
                bar.className = 'task-progress-bar';
                const fill = document.createElement('div');
                fill.className = 'task-progress-fill';
                fill.id = `${id}_fill`;
                bar.appendChild(fill);

                const meta = document.createElement('div');
                meta.className = 'task-meta-row';
                meta.id = `${id}_meta`;
                meta.innerHTML = '<span>0%</span><span>Starting...</span>';

                entry.append(bar, meta);
            }

            $('task-panel-body').prepend(entry);
            return id;
        },
        updateProgress(id, percent, metaText) {
            const fill = $(`${id}_fill`);
            const meta = $(`${id}_meta`);
            if (fill) fill.style.width = `${Math.max(0, Math.min(100, percent))}%`;
            if (meta) {
                meta.textContent = '';
                const p = document.createElement('span');
                p.textContent = `${percent}%`;
                const m = document.createElement('span');
                m.textContent = metaText || '';
                meta.append(p, m);
            }
        },
        complete(id, success, message) {
            const el = $(id);
            if (!el) return;
            const cancelBtn = el.querySelector('.task-cancel-btn');
            if (cancelBtn) cancelBtn.remove();
            const badge = el.querySelector('.task-status-badge');
            if (badge) {
                badge.textContent = '';
                const mark = document.createElement('span');
                mark.style.fontWeight = '700';
                mark.style.color = success ? 'var(--success)' : 'var(--danger)';
                mark.textContent = success ? '✓' : '✕';
                badge.appendChild(mark);
            }
            const meta = $(`${id}_meta`);
            if (meta && message) {
                meta.textContent = '';
                const span = document.createElement('span');
                span.style.color = success ? 'var(--success)' : 'var(--danger)';
                span.textContent = message;
                meta.appendChild(span);
            }
        }
    };

    function openModal(id) {
        const m = $(id);
        if (m) m.classList.add('active');
    }

    function closeModals() {
        document.querySelectorAll('.modal-overlay').forEach(m => {
            if (m.id !== 'modal-loading') m.classList.remove('active');
        });
    }

    function showLoading(text) {
        $('loading-text').textContent = text || 'Processing...';
        $('modal-loading').classList.add('active');
    }

    function hideLoading() {
        $('modal-loading').classList.remove('active');
    }

    // ==========================================
    // THEME ENGINE
    // ==========================================
    function applyTheme(theme) {
        if (!['dark', 'light', 'auto'].includes(theme)) theme = 'auto';
        currentTheme = theme;
        localStorage.setItem('ftp_theme', theme);
        document.documentElement.setAttribute('data-theme', theme);

        const effective = theme === 'auto'
            ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
            : theme;

        if (aceInstance) {
            aceInstance.setTheme(effective === 'light' ? 'ace/theme/chrome' : 'ace/theme/monokai');
        }

        const icon = theme === 'light' ? '☀️' : (theme === 'dark' ? '🌙' : '💻');
        $('theme-btn-icon').textContent = icon;
        $('auth-theme-icon').textContent = icon;
    }

    // ==========================================
    // WEB CRYPTO VAULT (PBKDF2 + AES-256-GCM)
    // ==========================================
    function bytesToBase64(bytes) {
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
    }

    function base64ToBytes(b64) {
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return bytes;
    }

    async function deriveAesKey(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            enc.encode(password),
            'PBKDF2',
            false,
            ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    async function encryptVaultV2(profiles, password) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const key = await deriveAesKey(password, salt, PBKDF2_ITERATIONS);
        const pt = new TextEncoder().encode(JSON.stringify(profiles));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt));
        return JSON.stringify({
            v: 2,
            alg: 'AES-GCM',
            kdf: 'PBKDF2-SHA256',
            iter: PBKDF2_ITERATIONS,
            salt: bytesToBase64(salt),
            iv: bytesToBase64(iv),
            data: bytesToBase64(ct)
        });
    }

    async function decryptVaultV2(payload, password) {
        const salt = base64ToBytes(payload.salt);
        const iv = base64ToBytes(payload.iv);
        const data = base64ToBytes(payload.data);
        const iter = Number(payload.iter) || PBKDF2_ITERATIONS;
        const key = await deriveAesKey(password, salt, iter);
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
        return JSON.parse(new TextDecoder().decode(pt));
    }

    async function ensureCryptoJs() {
        if (window.CryptoJS) return;
        if (!cryptoJsLoadPromise) {
            cryptoJsLoadPromise = loadScriptOnce(CRYPTO_JS_CDN);
        }
        await cryptoJsLoadPromise;
    }

    async function syncVault() {
        if (!vaultKey) return;
        const encrypted = await encryptVaultV2(savedProfiles, vaultKey);
        localStorage.setItem('ftp_vault', encrypted);
    }

    async function unlockVault() {
        const pw = $('master-password').value;
        if (!pw) return Toast.show('Please enter a Master Password.', 'warning');

        const raw = localStorage.getItem('ftp_vault');
        const btn = $('vault-unlock-btn');
        btn.disabled = true;

        try {
            if (raw) {
                let parsedV2 = null;
                if (raw.trim().startsWith('{')) {
                    try {
                        const obj = JSON.parse(raw);
                        if (obj && obj.v === 2 && obj.alg === 'AES-GCM') parsedV2 = obj;
                    } catch { }
                }

                if (parsedV2) {
                    savedProfiles = await decryptVaultV2(parsedV2, pw);
                    vaultKey = pw;
                    $('master-password').value = '';
                    renderProfiles();
                    Toast.show('Vault unlocked.', 'success');
                } else {
                    // Seamless one-time migration from legacy CryptoJS AES vault
                    await ensureCryptoJs();
                    const bytes = window.CryptoJS.AES.decrypt(raw, pw);
                    const decrypted = bytes.toString(window.CryptoJS.enc.Utf8);
                    if (!decrypted) throw new Error('Invalid password');
                    savedProfiles = JSON.parse(decrypted);
                    vaultKey = pw;
                    await syncVault();
                    $('master-password').value = '';
                    renderProfiles();
                    Toast.show('Vault unlocked & upgraded to AES-256-GCM (PBKDF2)!', 'success', 4500);
                }
            } else {
                if (pw.length < 6) {
                    btn.disabled = false;
                    return Toast.show('Please choose a Master Password of at least 6 characters.', 'warning');
                }
                vaultKey = pw;
                savedProfiles = [];
                await syncVault();
                $('master-password').value = '';
                renderProfiles();
                Toast.show('Master Password set! Encrypted vault initialized.', 'success');
            }
        } catch {
            Toast.show('Incorrect Master Password or corrupt vault.', 'error');
        } finally {
            btn.disabled = false;
        }
    }

    function lockVaultLocal() {
        vaultKey = '';
        savedProfiles = [];
        editingProfileIndex = null;
        editingResetHostKey = false;
        $('master-password').value = '';
        hideAllViews();
        $('vault-auth-view').classList.remove('hidden');
        updateVaultPromptText();
    }

    function updateVaultPromptText() {
        if (localStorage.getItem('ftp_vault')) {
            $('vault-title').textContent = 'Unlock Vault';
            $('vault-subtitle').textContent = 'Enter Master Password to decrypt your saved servers.';
            $('vault-unlock-btn').textContent = '🔓 Unlock Vault';
        } else {
            $('vault-title').textContent = 'Create Master Password';
            $('vault-subtitle').textContent = 'Choose a Master Password to encrypt your remote credentials (AES-256-GCM).';
            $('vault-unlock-btn').textContent = '🛡️ Set Master Password';
        }
    }

    function exportVaultBackup() {
        const raw = localStorage.getItem('ftp_vault');
        if (!raw) return Toast.show('No encrypted vault found to export.', 'warning');
        const dateStr = new Date().toISOString().slice(0, 10);
        const wrapper = JSON.stringify({
            app: 'FTPManager',
            exportedAt: new Date().toISOString(),
            vault: raw.trim().startsWith('{') ? JSON.parse(raw) : raw
        }, null, 2);
        const blob = new Blob([wrapper], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ftpm-vault-backup-${dateStr}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        Toast.show('Encrypted vault backup downloaded.', 'success');
    }

    async function submitImportVault() {
        const input = $('import-vault-file');
        const file = input.files && input.files[0];
        if (!file) return Toast.show('Select a vault backup .json file.', 'warning');

        try {
            const text = await file.text();
            const parsed = JSON.parse(text);
            let vaultStr = '';
            if (parsed && parsed.vault) {
                vaultStr = typeof parsed.vault === 'string' ? parsed.vault : JSON.stringify(parsed.vault);
            } else if (parsed && parsed.v === 2 && parsed.alg === 'AES-GCM') {
                vaultStr = JSON.stringify(parsed);
            } else {
                throw new Error('Unrecognized vault backup format.');
            }

            if (localStorage.getItem('ftp_vault')) {
                const ok = await confirmDialog({
                    title: 'Replace Existing Vault',
                    message: 'Importing this backup will replace your currently stored vault in this browser. Continue?',
                    confirmText: 'Replace Vault',
                    danger: true
                });
                if (!ok) return;
            }

            localStorage.setItem('ftp_vault', vaultStr);
            input.value = '';
            closeModals();
            lockVaultLocal();
            Toast.show('Vault imported! Enter its Master Password to unlock.', 'success');
        } catch (err) {
            Toast.show(err.message || 'Invalid vault backup file.', 'error');
        }
    }

    // ==========================================
    // API & SESSION LIFECYCLE
    // ==========================================
    async function apiCall(url, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const headers = { ...(options.headers || {}) };
        if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
            Object.assign(headers, CSRF_HEADER);
            lastUserActivityAt = Date.now();
        }
        const res = await fetch(url, { ...options, headers });
        if (res.status === 401) {
            handleSessionTimeout();
            return null;
        }
        return res;
    }

    function recordActivity() {
        lastUserActivityAt = Date.now();
    }

    function startSessionTimers(remainingMs = DEFAULT_IDLE_MS, maxIdleMs = DEFAULT_IDLE_MS) {
        stopSessionTimers();
        sessionMaxIdleMs = maxIdleMs || DEFAULT_IDLE_MS;
        sessionExpiresAt = Date.now() + (remainingMs || sessionMaxIdleMs);
        lastUserActivityAt = Date.now();
        updateSessionBadge();

        countdownInterval = setInterval(updateSessionBadge, 1000);

        // Only send heartbeat if the user actually interacted within the last 2 minutes
        heartbeatInterval = setInterval(async () => {
            if (Date.now() - lastUserActivityAt > 2 * 60 * 1000) return;
            try {
                const res = await fetch('/api/heartbeat', { method: 'POST', headers: CSRF_HEADER });
                if (res.status === 401) {
                    handleSessionTimeout();
                    return;
                }
                if (res.ok) {
                    const data = await res.json();
                    sessionMaxIdleMs = data.maxIdleMs || sessionMaxIdleMs;
                    sessionExpiresAt = Date.now() + (data.remainingMs || sessionMaxIdleMs);
                }
            } catch { }
        }, 60 * 1000);
    }

    function stopSessionTimers() {
        if (heartbeatInterval) { clearInterval(heartbeatInterval); heartbeatInterval = null; }
        if (countdownInterval) { clearInterval(countdownInterval); countdownInterval = null; }
    }

    function updateSessionBadge() {
        const badge = $('session-badge-indicator');
        if (!badge || !sessionExpiresAt) return;
        const leftMs = Math.max(0, sessionExpiresAt - Date.now());
        if (leftMs <= 0) {
            handleSessionTimeout();
            return;
        }
        const totalSec = Math.floor(leftMs / 1000);
        const mins = Math.floor(totalSec / 60);
        const secs = totalSec % 60;
        badge.textContent = `Active • ${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
        badge.classList.toggle('warning', leftMs < 2 * 60 * 1000);
    }

    function handleSessionTimeout() {
        stopSessionTimers();
        dirCache.clear();
        Toast.show('Session expired due to inactivity. Please reconnect.', 'warning', 5000);
        hideAllViews();
        $('vault-auth-view').classList.remove('hidden');
        updateVaultPromptText();
    }

    function hideAllViews() {
        $('vault-auth-view').classList.add('hidden');
        $('profiles-view').classList.add('hidden');
        $('login-view').classList.add('hidden');
        $('dashboard-view').classList.add('hidden');
        $('auth-theme-bar').classList.remove('hidden');
    }

    function showDashboard(title) {
        hideAllViews();
        $('dashboard-view').classList.remove('hidden');
        $('auth-theme-bar').classList.add('hidden');
        if (title) $('remote-host-title').textContent = title;
    }

    // ==========================================
    // SAVED PROFILES (CONNECT, EDIT, DELETE)
    // ==========================================
    function renderProfiles() {
        hideAllViews();
        $('profiles-view').classList.remove('hidden');
        const list = $('profile-list');
        list.textContent = '';

        if (!savedProfiles.length) {
            const empty = document.createElement('div');
            empty.style.cssText = 'text-align:center; padding:28px 12px; color:var(--text-muted);';
            const p = document.createElement('p');
            p.style.cssText = 'font-size:1rem; margin-bottom:6px;';
            p.textContent = 'No servers saved in your vault.';
            const small = document.createElement('small');
            small.textContent = 'Add your first server below to get started.';
            empty.append(p, small);
            list.appendChild(empty);
            return;
        }

        const frag = document.createDocumentFragment();
        savedProfiles.forEach((p, idx) => {
            const item = document.createElement('div');
            item.className = 'server-item';

            const meta = document.createElement('div');
            meta.className = 'server-meta';

            const titleLine = document.createElement('div');
            titleLine.className = 'server-title-line';

            const hostText = document.createElement('span');
            hostText.className = 'server-host-text';
            hostText.textContent = p.label ? p.label : p.host;
            hostText.title = p.label ? `${p.label} (${p.host})` : p.host;
            titleLine.appendChild(hostText);

            const protoBadge = document.createElement('span');
            protoBadge.className = 'badge-type';
            protoBadge.textContent = getProtocolLabel(p);
            titleLine.appendChild(protoBadge);

            if (p.privateKey) {
                const keyBadge = document.createElement('span');
                keyBadge.className = 'badge-type badge-key';
                keyBadge.textContent = 'KEY';
                keyBadge.title = 'SSH Private Key configured';
                titleLine.appendChild(keyBadge);
            }
            if (p.trustedHostKey) {
                const pinBadge = document.createElement('span');
                pinBadge.className = 'badge-type badge-key';
                pinBadge.textContent = 'PINNED';
                pinBadge.title = `Pinned SSH fingerprint: ${p.trustedHostKey}`;
                titleLine.appendChild(pinBadge);
            }
            if (p.allowInsecureTls && normalizeFormMode(p) !== 'sftp') {
                const warnBadge = document.createElement('span');
                warnBadge.className = 'badge-type badge-warn';
                warnBadge.textContent = 'TLS*';
                warnBadge.title = 'Self-signed / legacy TLS allowed';
                titleLine.appendChild(warnBadge);
            }

            const sub = document.createElement('div');
            sub.className = 'server-sub-text';
            const portText = p.port || (normalizeFormMode(p) === 'sftp' ? 22 : 21);
            sub.textContent = `${p.username}@${p.host}:${portText}${p.defaultDir ? ' • /' + p.defaultDir : ''}`;

            meta.append(titleLine, sub);

            const actions = document.createElement('div');
            actions.className = 'server-actions';

            const connectBtn = document.createElement('button');
            connectBtn.type = 'button';
            connectBtn.className = 'btn btn-primary btn-connect';
            connectBtn.textContent = '⚡ Connect';
            connectBtn.addEventListener('click', () => connectProfile(idx));

            const editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'btn btn-secondary btn-icon';
            editBtn.textContent = '✏️';
            editBtn.title = 'Edit Connection';
            editBtn.setAttribute('aria-label', 'Edit Connection');
            editBtn.addEventListener('click', () => openEditProfileForm(idx));

            const delBtn = document.createElement('button');
            delBtn.type = 'button';
            delBtn.className = 'btn btn-secondary btn-icon';
            delBtn.textContent = '🗑️';
            delBtn.title = 'Delete Connection';
            delBtn.setAttribute('aria-label', 'Delete Connection');
            delBtn.addEventListener('click', () => deleteProfile(idx));

            actions.append(connectBtn, editBtn, delBtn);
            item.append(meta, actions);
            frag.appendChild(item);
        });
        list.appendChild(frag);
    }

    function updateProtocolFormFields() {
        const mode = $('login-mode').value;
        const isSftp = mode === 'sftp';
        $('port').placeholder = isSftp ? '22' : '21';
        $('ftp-tls-group').classList.toggle('hidden', isSftp);
        $('sftp-key-group').classList.toggle('hidden', !isSftp);
    }

    function showNewProfileForm() {
        editingProfileIndex = null;
        editingResetHostKey = false;
        hideAllViews();
        $('login-view').classList.remove('hidden');

        $('login-view-icon').textContent = '🌐';
        $('login-view-title').textContent = 'Add Remote Server';
        $('login-view-subtitle').textContent = 'FTP, FTPS or SFTP connection credentials';
        $('save-only-btn').classList.add('hidden');
        $('login-btn').textContent = 'Save & Connect';

        $('profile-label').value = '';
        $('login-mode').value = 'ftp-auto';
        $('host').value = '';
        $('port').value = '';
        $('username').value = '';
        $('password').value = '';
        $('password').type = 'password';
        $('default-dir').value = '';
        $('allow-insecure-tls').checked = false;
        $('ssh-private-key').value = '';
        $('ssh-passphrase').value = '';
        $('clear-ssh-key').checked = false;

        $('pw-edit-hint').classList.add('hidden');
        $('key-edit-hint').classList.add('hidden');
        $('clear-key-wrap').classList.add('hidden');
        $('pinned-hostkey-box').classList.add('hidden');
        $('login-advanced-details').open = false;

        updateProtocolFormFields();
        $('host').focus();
    }

    function openEditProfileForm(idx) {
        const p = savedProfiles[idx];
        if (!p) return;

        editingProfileIndex = idx;
        editingResetHostKey = false;
        hideAllViews();
        $('login-view').classList.remove('hidden');

        const mode = normalizeFormMode(p);
        $('login-view-icon').textContent = '✏️';
        $('login-view-title').textContent = 'Edit Remote Server';
        $('login-view-subtitle').textContent = 'Update password or connection details without deleting';
        $('save-only-btn').classList.remove('hidden');
        $('login-btn').textContent = 'Save & Connect';

        $('profile-label').value = p.label || '';
        $('login-mode').value = mode;
        $('host').value = p.host || '';
        $('port').value = p.port || '';
        $('username').value = p.username || '';
        // Leave password blank so user can either leave unchanged or enter a new password
        $('password').value = '';
        $('password').type = 'password';
        $('default-dir').value = p.defaultDir || '';
        $('allow-insecure-tls').checked = Boolean(p.allowInsecureTls);
        $('ssh-private-key').value = '';
        $('ssh-passphrase').value = '';
        $('clear-ssh-key').checked = false;

        $('pw-edit-hint').classList.remove('hidden');
        $('key-edit-hint').classList.toggle('hidden', !p.privateKey);
        $('clear-key-wrap').classList.toggle('hidden', !p.privateKey);

        if (p.trustedHostKey) {
            $('pinned-hostkey-box').classList.remove('hidden');
            $('pinned-hostkey-value').textContent = p.trustedHostKey;
        } else {
            $('pinned-hostkey-box').classList.add('hidden');
        }

        $('login-advanced-details').open = Boolean(p.allowInsecureTls || p.privateKey || p.trustedHostKey);
        updateProtocolFormFields();
        $('password').focus();
    }

    function collectProfileFromForm() {
        const isEditing = editingProfileIndex !== null && Boolean(savedProfiles[editingProfileIndex]);
        const existing = isEditing ? savedProfiles[editingProfileIndex] : null;

        const mode = $('login-mode').value;
        const label = $('profile-label').value.trim().slice(0, 80);
        const host = $('host').value.trim();
        const portRaw = $('port').value.trim();
        const username = $('username').value.trim();
        const typedPassword = $('password').value;
        const defaultDir = $('default-dir').value.trim().replace(/\\/g, '/').replace(/^\/+/, '');
        const allowInsecureTls = $('allow-insecure-tls').checked;
        const typedKey = $('ssh-private-key').value.trim();
        const typedPassphrase = $('ssh-passphrase').value;
        const clearKey = $('clear-ssh-key').checked;

        if (!host || !username) {
            Toast.show('Please enter host and username.', 'warning');
            return null;
        }
        if (portRaw) {
            const pNum = parseInt(portRaw, 10);
            if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) {
                Toast.show('Port must be between 1 and 65535.', 'warning');
                return null;
            }
        }

        const password = (isEditing && typedPassword === '') ? (existing.password || '') : typedPassword;
        let privateKey = '';
        let passphrase = '';
        if (mode === 'sftp' && !clearKey) {
            privateKey = typedKey || (existing ? (existing.privateKey || '') : '');
            passphrase = typedPassphrase !== '' ? typedPassphrase : (typedKey ? '' : (existing ? (existing.passphrase || '') : ''));
        }

        let trustedHostKey = null;
        if (mode === 'sftp' && existing && existing.trustedHostKey && !editingResetHostKey && existing.host === host && String(existing.port || 22) === String(portRaw || 22)) {
            trustedHostKey = existing.trustedHostKey;
        }

        return {
            label,
            mode,
            exactMode: mode === 'sftp' ? 'sftp' : (mode === 'ftps' ? 'ftps' : (mode === 'ftp-plain' ? 'ftp' : null)),
            host,
            port: portRaw,
            username,
            password,
            defaultDir,
            allowInsecureTls: mode === 'sftp' ? false : allowInsecureTls,
            privateKey,
            passphrase,
            trustedHostKey
        };
    }

    function findDuplicateProfileIndex(candidate, excludeIndex) {
        return savedProfiles.findIndex((p, idx) => (
            idx !== excludeIndex &&
            p.host.toLowerCase() === candidate.host.toLowerCase() &&
            p.username === candidate.username &&
            normalizeFormMode(p) === candidate.mode &&
            String(p.port || (normalizeFormMode(p) === 'sftp' ? 22 : 21)) === String(candidate.port || (candidate.mode === 'sftp' ? 22 : 21))
        ));
    }

    async function saveProfileOnly() {
        const candidate = collectProfileFromForm();
        if (!candidate) return;

        const isEditing = editingProfileIndex !== null;
        if (isEditing) {
            const dupIdx = findDuplicateProfileIndex(candidate, editingProfileIndex);
            if (dupIdx >= 0) {
                const ok = await confirmDialog({
                    title: 'Duplicate Connection Exists',
                    message: 'Another saved profile already uses this host, port, protocol, and username. Save anyway?',
                    confirmText: 'Save Anyway'
                });
                if (!ok) return;
            }
            savedProfiles[editingProfileIndex] = candidate;
            await syncVault();
            editingProfileIndex = null;
            editingResetHostKey = false;
            renderProfiles();
            Toast.show('Connection updated in encrypted vault.', 'success');
        }
    }

    async function performLogin(payload, targetProfileIdx) {
        const displayName = payload.label ? `${payload.label} (${payload.host})` : `${payload.username}@${payload.host}`;
        showLoading(`Connecting to ${payload.host}...`);
        try {
            const res = await fetch('/api/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...CSRF_HEADER },
                body: JSON.stringify(payload)
            });
            hideLoading();

            const data = await res.json().catch(() => ({}));
            if (res.status === 409 && data.code === 'HOST_KEY_MISMATCH') {
                pendingHostKeyRetry = { payload, targetProfileIdx, newFingerprint: data.fingerprint };
                $('hk-expected').textContent = data.expectedFingerprint || 'Unknown';
                $('hk-received').textContent = data.fingerprint || 'Unknown';
                openModal('modal-hostkey-mismatch');
                return false;
            }

            if (!res.ok) {
                Toast.show(data.error || 'Connection failed. Check details.', 'error', 5000);
                return false;
            }

            // Persist resolved exactMode and pinned SSH host key fingerprint
            const updatedProfile = {
                ...payload,
                exactMode: data.exactMode || payload.exactMode,
                trustedHostKey: data.hostFingerprint || payload.trustedHostKey || null
            };

            if (targetProfileIdx !== null && targetProfileIdx >= 0 && savedProfiles[targetProfileIdx]) {
                savedProfiles[targetProfileIdx] = updatedProfile;
                await syncVault();
            } else if (vaultKey) {
                const dupIdx = findDuplicateProfileIndex(updatedProfile, -1);
                if (dupIdx >= 0) savedProfiles[dupIdx] = updatedProfile;
                else savedProfiles.push(updatedProfile);
                await syncVault();
            }

            editingProfileIndex = null;
            editingResetHostKey = false;
            dirCache.clear();
            activeServerKey = `${payload.username}@${payload.host}:${payload.port || (payload.mode === 'sftp' ? 22 : 21)}`;
            const protoTag = (data.exactMode || data.mode || payload.mode).toUpperCase();
            showDashboard(`${displayName} (${protoTag})`);
            startSessionTimers(data.remainingMs, data.maxIdleMs);
            await loadFiles(updatedProfile.defaultDir || '', true);
            Toast.show(`Connected to ${payload.host}`, 'success');
            return true;
        } catch {
            hideLoading();
            Toast.show('Network error during connection.', 'error');
            return false;
        }
    }

    async function saveAndLogin() {
        const candidate = collectProfileFromForm();
        if (!candidate) return;
        const btn = $('login-btn');
        btn.disabled = true;
        btn.textContent = 'Connecting...';
        try {
            await performLogin(candidate, editingProfileIndex);
        } finally {
            btn.disabled = false;
            btn.textContent = 'Save & Connect';
        }
    }

    async function connectProfile(idx) {
        const p = savedProfiles[idx];
        if (!p) return;
        await performLogin({ ...p, mode: normalizeFormMode(p) }, idx);
    }

    async function deleteProfile(idx) {
        const target = savedProfiles[idx];
        if (!target) return;
        const name = target.label ? `${target.label} (${target.host})` : `${target.host} (${target.username})`;
        const confirmed = await confirmDialog({
            title: 'Delete Server Profile',
            message: `Remove "${name}" from your encrypted vault?`,
            confirmText: 'Delete Profile',
            danger: true
        });
        if (!confirmed) return;
        savedProfiles.splice(idx, 1);
        await syncVault();
        renderProfiles();
        Toast.show('Server profile removed.', 'info');
    }

    async function logout(lockVaultAfter = false) {
        const dirtyTabs = editorTabs.filter(t => t.isDirty);
        const msg = dirtyTabs.length
            ? `You have ${dirtyTabs.length} unsaved editor tab(s). Disconnect anyway?`
            : (lockVaultAfter ? 'Disconnect from the remote server and lock your vault?' : 'Log out and terminate the active remote connection?');
        const confirmed = await confirmDialog({
            title: lockVaultAfter ? 'Disconnect & Lock Vault' : 'Disconnect Session',
            message: msg,
            confirmText: lockVaultAfter ? 'Lock Vault' : 'Disconnect',
            danger: true
        });
        if (!confirmed) return;

        stopSessionTimers();
        editorTabs.length = 0;
        activeTabPath = null;
        dirCache.clear();
        try {
            await fetch('/api/logout', { method: 'POST', headers: CSRF_HEADER });
        } catch { }

        if (lockVaultAfter || !vaultKey) {
            window.location.reload();
        } else {
            renderProfiles();
        }
    }

    // Master password update
    function evaluatePasswordStrength(pw) {
        const fill = $('pw-strength-fill');
        let score = 0;
        if (pw.length >= 6) score += 25;
        if (pw.length >= 10) score += 25;
        if (/[0-9]/.test(pw)) score += 25;
        if (/[^a-zA-Z0-9]/.test(pw)) score += 25;
        fill.style.width = `${score}%`;
        fill.style.background = score <= 25 ? 'var(--danger)' : (score <= 50 ? 'var(--warning)' : (score <= 75 ? 'var(--info)' : 'var(--success)'));
    }

    async function submitChangeMasterPassword() {
        const current = $('current-master-pw').value;
        const newPw = $('new-master-pw').value;
        const confirmPw = $('confirm-master-pw').value;
        if (current !== vaultKey) return Toast.show('Current Master Password is incorrect.', 'error');
        if (!newPw || newPw.length < 6) return Toast.show('New Master Password must be at least 6 characters.', 'warning');
        if (newPw !== confirmPw) return Toast.show('New passwords do not match.', 'warning');

        vaultKey = newPw;
        await syncVault();
        closeModals();
        Toast.show('Master Password updated & vault re-encrypted (AES-256-GCM)!', 'success');
    }

    // ==========================================
    // EXPLORER, SORTING, CACHE & DEEP SEARCH
    // ==========================================
    function invalidateDirCache(dir = null) {
        if (dir === null) dirCache.clear();
        else dirCache.delete(dir);
    }

    async function loadFiles(dir, forceRefresh = false) {
        const cleanDir = dir ? dir.replace(/^\/+/, '').replace(/\/+$/, '') : '';
        if (isSearchMode) exitDeepSearch(false);

        currentDir = cleanDir;
        selectedPaths.clear();
        renderBreadcrumbs(currentDir);
        renderBookmarksBar();
        renderClipboardBar();

        const cached = !forceRefresh ? dirCache.get(currentDir) : null;
        if (cached && (Date.now() - cached.ts < DIR_CACHE_TTL_MS)) {
            allCurrentFiles = cached.files;
            applyFilterAndSort();
            return;
        }

        const tbody = $('file-table-body');
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:38px;"><div class="spinner spinner-large" style="margin:0 auto 10px auto;"></div><div style="color:var(--text-muted); font-size:0.87rem;">Loading directory...</div></td></tr>';
        if (viewMode === 'grid') {
            $('file-grid-body').innerHTML = '<div class="grid-empty"><div class="spinner spinner-large" style="margin:0 auto 10px auto;"></div><div>Loading directory...</div></div>';
        }

        const res = await apiCall(`/api/files?dir=${encodeURIComponent(currentDir)}`);
        if (!res) return;
        if (res.ok) {
            const data = await res.json();
            allCurrentFiles = data.files || [];
            dirCache.set(currentDir, { files: allCurrentFiles, ts: Date.now() });
            applyFilterAndSort();
        } else {
            const data = await res.json().catch(() => ({}));
            tbody.textContent = '';
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 6;
            td.style.cssText = 'text-align:center; padding:30px; color:var(--danger);';
            td.textContent = data.error || 'Failed to read directory. Please refresh.';
            tr.appendChild(td);
            tbody.appendChild(tr);
            if (viewMode === 'grid') {
                $('file-grid-body').textContent = data.error || 'Failed to read directory. Please refresh.';
            }
        }
    }

    // Bookmarks (per server)
    function getServerBookmarks() {
        return Array.isArray(bookmarksMap[activeServerKey]) ? bookmarksMap[activeServerKey] : [];
    }

    function saveBookmarksMap() {
        localStorage.setItem('ftp_bookmarks_v1', JSON.stringify(bookmarksMap));
    }

    function toggleCurrentBookmark() {
        const list = [...getServerBookmarks()];
        const target = currentDir || '';
        const idx = list.indexOf(target);
        if (idx >= 0) {
            list.splice(idx, 1);
            Toast.show(`Removed bookmark /${target}`, 'info');
        } else {
            list.push(target);
            Toast.show(`Pinned /${target || '(Root)'} to bookmarks`, 'success');
        }
        bookmarksMap[activeServerKey] = list;
        saveBookmarksMap();
        renderBookmarksBar();
    }

    function renderBookmarksBar() {
        const list = getServerBookmarks();
        const star = $('btn-toggle-bookmark');
        const isPinned = list.includes(currentDir || '');
        star.textContent = isPinned ? '★' : '☆';
        star.classList.toggle('active', isPinned);
        star.title = isPinned ? 'Remove current folder bookmark' : 'Pin current folder as bookmark';

        const bar = $('bookmarks-bar');
        bar.textContent = '';
        if (!list.length) {
            bar.classList.add('hidden');
            return;
        }
        bar.classList.remove('hidden');
        list.forEach(bm => {
            const chip = document.createElement('span');
            chip.className = 'bookmark-chip';
            const label = document.createElement('span');
            label.textContent = `★ ${bm ? '/' + bm : '/ (Root)'}`;
            label.addEventListener('click', () => loadFiles(bm));

            const rm = document.createElement('button');
            rm.type = 'button';
            rm.className = 'bookmark-chip-remove';
            rm.textContent = '✕';
            rm.title = 'Remove bookmark';
            rm.addEventListener('click', (e) => {
                e.stopPropagation();
                bookmarksMap[activeServerKey] = getServerBookmarks().filter(x => x !== bm);
                saveBookmarksMap();
                renderBookmarksBar();
            });
            chip.append(label, rm);
            bar.appendChild(chip);
        });
    }

    function renderBreadcrumbs(dir) {
        const container = $('breadcrumbs-container');
        container.textContent = '';

        const rootPill = document.createElement('span');
        rootPill.className = `crumb-pill ${!dir ? 'active' : ''}`;
        rootPill.textContent = '🏠 Root';
        rootPill.addEventListener('click', () => loadFiles(''));
        container.appendChild(rootPill);

        if (dir) {
            const parts = dir.split('/').filter(Boolean);
            let accum = '';
            parts.forEach((part, idx) => {
                accum += (idx > 0 ? '/' : '') + part;
                const target = accum;

                const sep = document.createElement('span');
                sep.className = 'crumb-sep';
                sep.textContent = '›';
                container.appendChild(sep);

                const pill = document.createElement('span');
                pill.className = `crumb-pill ${idx === parts.length - 1 ? 'active' : ''}`;
                pill.textContent = part;
                pill.addEventListener('click', () => loadFiles(target));
                container.appendChild(pill);
            });
        }
    }

    function sortFiles(files) {
        const dirMult = sortState.dir === 'asc' ? 1 : -1;
        return [...files].sort((a, b) => {
            if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
            if (sortState.field === 'size') {
                const diff = (a.rawSize || 0) - (b.rawSize || 0);
                return diff !== 0 ? diff * dirMult : collator.compare(a.name, b.name);
            }
            if (sortState.field === 'modified') {
                const diff = (a.modifyTime || 0) - (b.modifyTime || 0);
                return diff !== 0 ? diff * dirMult : collator.compare(a.name, b.name);
            }
            return collator.compare(a.name, b.name) * dirMult;
        });
    }

    function updateSortIndicators() {
        ['name', 'size', 'modified'].forEach(f => {
            const el = $(`sort-ind-${f}`);
            if (!el) return;
            el.textContent = sortState.field === f ? (sortState.dir === 'asc' ? '▲' : '▼') : '';
        });
    }

    function setViewMode(mode) {
        viewMode = mode === 'grid' ? 'grid' : 'list';
        localStorage.setItem('ftp_view_mode', viewMode);
        $('btn-view-list').classList.toggle('active', viewMode === 'list');
        $('btn-view-grid').classList.toggle('active', viewMode === 'grid');
        $('list-view-container').classList.toggle('hidden', viewMode !== 'list');
        $('grid-view-container').classList.toggle('hidden', viewMode !== 'grid');
        renderFileList(visibleFiles);
    }

    function matchesTypeFilter(f) {
        if (typeFilter === 'all') return true;
        if (typeFilter === 'folder') return Boolean(f.isDirectory);
        if (f.isDirectory) return false;
        const ext = f.ext || getExt(f.name);
        if (typeFilter === 'text') return isTextFile(f.name, f.category);
        if (typeFilter === 'media') return MEDIA_EXTS.has(ext);
        if (typeFilter === 'archive') return ARCHIVE_EXTS.has(ext);
        return true;
    }

    function applyFilterAndSort() {
        const query = $('filter-input').value.trim().toLowerCase();
        $('filter-clear').style.display = query ? 'block' : 'none';

        let hiddenCount = 0;
        let filtered = allCurrentFiles.filter(f => {
            const isDot = f.name && f.name.startsWith('.');
            if (isDot && !showHidden) {
                hiddenCount++;
                return false;
            }
            if (!matchesTypeFilter(f)) return false;
            if (!isSearchMode && query && !f.name.toLowerCase().includes(query)) return false;
            return true;
        });

        const hiddenBtn = $('btn-toggle-hidden');
        hiddenBtn.textContent = showHidden
            ? '👁️ .* Hidden: On'
            : `🙈 .* Hidden: Off${hiddenCount ? ` (${hiddenCount})` : ''}`;

        visibleFiles = sortFiles(filtered);
        // Drop any selected paths no longer visible
        const visibleSet = new Set(visibleFiles.map(f => f.path));
        selectedPaths.forEach(p => { if (!visibleSet.has(p)) selectedPaths.delete(p); });

        updateSortIndicators();
        renderFileList(visibleFiles);
    }

    function openItemDefault(f) {
        const ext = f.ext || getExt(f.name);
        if (f.isDirectory) return loadFiles(f.path);
        if (MEDIA_EXTS.has(ext)) return openMedia(f.path);
        if (isTextFile(f.name, f.category)) return openEditor(f.path);
        if (ARCHIVE_EXTS.has(ext)) return promptArchiveActions(f);
        return promptBinaryActions(f);
    }

    function makeActionButton(icon, title, extraClass, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `action-btn ${extraClass || ''}`.trim();
        btn.textContent = icon;
        btn.title = title;
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            onClick();
        });
        return btn;
    }

    async function moveSingleIntoFolder(srcPath, destFolderPath) {
        if (!srcPath || srcPath === destFolderPath) return;
        const conflictMode = $('conflict-mode').value || 'overwrite';
        const tid = TaskManager.add(`Moving to /${destFolderPath || ''}`);
        const res = await apiCall('/api/move', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths: [srcPath], destDir: destFolderPath, conflictMode })
        });
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Moved');
            Toast.show(`Moved into /${destFolderPath || ''}.`, 'success');
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || 'Failed to move item.', 'error');
        }
    }

    function wireRowDragDrop(el, f) {
        el.draggable = true;
        el.addEventListener('dragstart', (e) => {
            draggedPath = f.path;
            if (e.dataTransfer) {
                e.dataTransfer.effectAllowed = 'move';
                e.dataTransfer.setData('text/plain', f.path);
            }
        });
        el.addEventListener('dragend', () => {
            draggedPath = null;
            document.querySelectorAll('.drag-target').forEach(node => node.classList.remove('drag-target'));
        });
        if (f.isDirectory) {
            el.addEventListener('dragover', (e) => {
                if (!draggedPath || draggedPath === f.path) return;
                e.preventDefault();
                el.classList.add('drag-target');
            });
            el.addEventListener('dragleave', () => el.classList.remove('drag-target'));
            el.addEventListener('drop', (e) => {
                if (!draggedPath || draggedPath === f.path) return;
                e.preventDefault();
                e.stopPropagation();
                el.classList.remove('drag-target');
                const src = draggedPath;
                draggedPath = null;
                moveSingleIntoFolder(src, f.path);
            });
        }
    }

    function renderFileList(files) {
        const foldersCount = files.filter(f => f.isDirectory).length;
        const filesCount = files.length - foldersCount;
        const totalBytes = files.reduce((sum, f) => sum + (f.isDirectory ? 0 : (f.rawSize || 0)), 0);
        const sizeSummary = filesCount ? ` • ${formatHumanSize(totalBytes)}` : '';
        $('explorer-count-status').textContent = `${files.length} item${files.length === 1 ? '' : 's'} (${foldersCount} folder${foldersCount === 1 ? '' : 's'}, ${filesCount} file${filesCount === 1 ? '' : 's'})${sizeSummary}`;

        $('select-all-cb').checked = files.length > 0 && selectedPaths.size === files.length;
        $('list-view-container').classList.toggle('hidden', viewMode !== 'list');
        $('grid-view-container').classList.toggle('hidden', viewMode !== 'grid');

        try {
            if (viewMode === 'grid') {
                renderGridView(files);
            } else {
                renderListView(files);
            }
        } catch (err) {
            console.error('Render view error:', err);
            const msg = `Unable to display items: ${err.message || 'Unknown error'}`;
            if (viewMode === 'grid') {
                const grid = $('file-grid-body');
                grid.textContent = '';
                const div = document.createElement('div');
                div.className = 'grid-empty';
                div.style.color = 'var(--danger)';
                div.textContent = msg;
                grid.appendChild(div);
            } else {
                const tbody = $('file-table-body');
                tbody.textContent = '';
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 6;
                td.style.cssText = 'text-align:center; padding:30px; color:var(--danger);';
                td.textContent = msg;
                tr.appendChild(td);
                tbody.appendChild(tr);
            }
        }
        updateBulkSelection();
    }

    function renderGridView(files) {
        const grid = $('file-grid-body');
        grid.textContent = '';

        if (!files.length) {
            const empty = document.createElement('div');
            empty.className = 'grid-empty';
            empty.textContent = isSearchMode ? 'No matching files found.' : 'Folder is empty.';
            grid.appendChild(empty);
            return;
        }

        const frag = document.createDocumentFragment();
        files.forEach(f => {
            const ext = f.ext || getExt(f.name);
            const isImg = !f.isDirectory && IMAGE_EXTS.has(ext);
            const card = document.createElement('div');
            card.className = `file-grid-card ${selectedPaths.has(f.path) ? 'selected' : ''}`;
            card.dataset.path = f.path;
            wireRowDragDrop(card, f);

            card.addEventListener('click', (e) => {
                if (e.target.closest('.file-cb') || e.target.closest('.kebab-btn')) return;
                openItemDefault(f);
            });
            card.addEventListener('contextmenu', (e) => {
                e.preventDefault();
                showContextMenu(e, f);
            });

            const top = document.createElement('div');
            top.className = 'grid-card-top';
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'file-cb';
            cb.value = f.path;
            cb.checked = selectedPaths.has(f.path);
            cb.addEventListener('change', () => {
                if (cb.checked) selectedPaths.add(f.path);
                else selectedPaths.delete(f.path);
                card.classList.toggle('selected', cb.checked);
                updateBulkSelection();
            });
            const menuBtn = document.createElement('button');
            menuBtn.type = 'button';
            menuBtn.className = 'kebab-btn';
            menuBtn.style.cssText = 'width:28px; height:28px; font-size:1rem;';
            menuBtn.textContent = '⋮';
            menuBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                if (window.innerWidth <= 768) openMobileActionSheet(f);
                else showContextMenu(e, f, menuBtn);
            });
            top.append(cb, menuBtn);

            const preview = document.createElement('div');
            preview.className = 'grid-card-preview';
            if (isImg) {
                const img = document.createElement('img');
                img.src = `/api/stream?file=${encodeURIComponent(f.path)}`;
                img.alt = f.name;
                img.loading = 'lazy';
                img.addEventListener('error', () => {
                    preview.textContent = getFileIcon(f);
                });
                preview.appendChild(img);
            } else {
                preview.textContent = getFileIcon(f);
            }

            const name = document.createElement('div');
            name.className = 'grid-card-name';
            name.textContent = f.name;
            name.title = f.path;

            const meta = document.createElement('div');
            meta.className = 'grid-card-meta';
            meta.textContent = [
                f.isDirectory ? 'Folder' : formatHumanSize(f.rawSize),
                f.permissions || ''
            ].filter(Boolean).join(' • ');

            card.append(top, preview, name, meta);
            frag.appendChild(card);
        });
        grid.appendChild(frag);
    }

    function renderListView(files) {
        const tbody = $('file-table-body');
        tbody.textContent = '';

        if (!files.length) {
            const tr = document.createElement('tr');
            const td = document.createElement('td');
            td.colSpan = 6;
            td.style.cssText = 'text-align:center; padding:42px; color:var(--text-muted);';
            td.textContent = isSearchMode ? 'No matching files found.' : 'Folder is empty.';
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        const frag = document.createDocumentFragment();
        files.forEach(f => {
            const ext = f.ext || getExt(f.name);
            const isDir = f.isDirectory;
            const isMedia = !isDir && MEDIA_EXTS.has(ext);
            const isZip = !isDir && ARCHIVE_EXTS.has(ext);
            const isText = !isDir && isTextFile(f.name, f.category);
            const sizeLabel = isDir ? '-' : formatHumanSize(f.rawSize);
            const modLabel = formatDate(f.modifyTime);
            const permLabel = f.permissions || '-';

            const tr = document.createElement('tr');
            tr.className = `file-row ${selectedPaths.has(f.path) ? 'selected' : ''}`;
            tr.dataset.path = f.path;
            wireRowDragDrop(tr, f);

            tr.addEventListener('contextmenu', (e) => {
                e.preventDefault();
                showContextMenu(e, f);
            });

            // Mobile long-press
            let touchTimer = null;
            let startX = 0;
            let startY = 0;
            let longPressed = false;
            tr.addEventListener('touchstart', (e) => {
                if (e.target.closest('.col-check') || e.target.closest('.col-actions')) return;
                longPressed = false;
                startX = e.touches[0].clientX;
                startY = e.touches[0].clientY;
                touchTimer = setTimeout(() => {
                    longPressed = true;
                    if (navigator.vibrate) try { navigator.vibrate(35); } catch { }
                    openMobileActionSheet(f);
                }, 450);
            }, { passive: true });
            tr.addEventListener('touchmove', (e) => {
                if (Math.abs(e.touches[0].clientX - startX) > 8 || Math.abs(e.touches[0].clientY - startY) > 8) {
                    clearTimeout(touchTimer);
                }
            }, { passive: true });
            tr.addEventListener('touchend', (e) => {
                clearTimeout(touchTimer);
                if (longPressed) {
                    e.preventDefault();
                    e.stopPropagation();
                }
            });
            tr.addEventListener('touchcancel', () => clearTimeout(touchTimer));

            // Checkbox
            const tdCheck = document.createElement('td');
            tdCheck.className = 'col-check';
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'file-cb';
            cb.value = f.path;
            cb.checked = selectedPaths.has(f.path);
            cb.addEventListener('change', () => {
                if (cb.checked) selectedPaths.add(f.path);
                else selectedPaths.delete(f.path);
                tr.classList.toggle('selected', cb.checked);
                updateBulkSelection();
            });
            tdCheck.appendChild(cb);

            // Name & sub-meta
            const tdName = document.createElement('td');
            tdName.className = 'col-name';
            const info = document.createElement('div');
            info.className = 'item-info';
            info.addEventListener('click', () => openItemDefault(f));

            const iconSpan = document.createElement('span');
            iconSpan.className = 'file-icon';
            iconSpan.textContent = getFileIcon(f);

            const details = document.createElement('div');
            details.className = 'item-details';

            const titleRow = document.createElement('div');
            titleRow.className = 'item-title-row';

            const nameSpan = document.createElement('span');
            nameSpan.className = 'item-name';
            nameSpan.textContent = f.name;
            nameSpan.title = f.path;
            titleRow.appendChild(nameSpan);

            if (!isDir && ext && ext.length <= 6) {
                const badge = document.createElement('span');
                badge.className = 'badge-type';
                badge.textContent = ext.toUpperCase();
                titleRow.appendChild(badge);
            }
            details.appendChild(titleRow);

            if (isSearchMode && f.parentDir !== undefined) {
                const pHint = document.createElement('div');
                pHint.className = 'item-parent-hint';
                pHint.textContent = f.parentDir ? `/${f.parentDir}` : '/';
                details.appendChild(pHint);
            }

            const subMeta = document.createElement('div');
            subMeta.className = 'item-sub-meta';
            subMeta.textContent = [
                isDir ? 'Folder' : sizeLabel,
                modLabel !== '-' ? modLabel : '',
                permLabel !== '-' ? permLabel : ''
            ].filter(Boolean).join(' • ');
            details.appendChild(subMeta);

            info.append(iconSpan, details);
            tdName.appendChild(info);

            // Size
            const tdSize = document.createElement('td');
            tdSize.className = 'col-size';
            tdSize.textContent = sizeLabel;

            // Modified
            const tdMod = document.createElement('td');
            tdMod.className = 'col-modified';
            tdMod.textContent = modLabel;

            // Permissions
            const tdPerms = document.createElement('td');
            tdPerms.className = 'col-perms';
            if (f.permissions) {
                const pill = document.createElement('button');
                pill.type = 'button';
                pill.className = 'perm-pill';
                pill.textContent = f.permissions;
                pill.title = `${f.permissionsStr || ''} — Click to edit permissions`;
                pill.addEventListener('click', (e) => {
                    e.stopPropagation();
                    openChmodModal(f);
                });
                tdPerms.appendChild(pill);
            } else {
                tdPerms.textContent = '-';
            }

            // Actions (compact 6 primary + "⋯" More menu so zero overflow at any desktop width)
            const tdActions = document.createElement('td');
            tdActions.className = 'col-actions';

            const desktopActs = document.createElement('div');
            desktopActs.className = 'desktop-actions';

            if (!isDir) {
                if (isMedia) desktopActs.appendChild(makeActionButton('👁️', 'Preview', '', () => openMedia(f.path)));
                else if (isText) desktopActs.appendChild(makeActionButton('✏️', 'Edit', '', () => openEditor(f.path)));
                else if (isZip) desktopActs.appendChild(makeActionButton('📦', 'Extract', '', () => executeUnzip(f.path)));
                desktopActs.appendChild(makeActionButton('⬇️', 'Download', '', () => downloadSingle(f.path)));
            } else {
                desktopActs.appendChild(makeActionButton('⬇️', 'Download as Zip', '', () => downloadFolder(f.path)));
            }
            desktopActs.appendChild(makeActionButton('🔄', 'Rename', '', () => openSingleRename(f.path, f.name)));
            desktopActs.appendChild(makeActionButton('📋', 'Copy', '', () => copyToClipboard([f.path], 'copy')));
            desktopActs.appendChild(makeActionButton('✂️', 'Cut / Move', '', () => copyToClipboard([f.path], 'move')));
            desktopActs.appendChild(makeActionButton('🗑️', 'Delete', 'del-action', () => singleDelete(f.path)));
            const moreBtn = document.createElement('button');
            moreBtn.type = 'button';
            moreBtn.className = 'action-btn';
            moreBtn.textContent = '⋯';
            moreBtn.title = 'More actions (Properties, chmod, Duplicate, Zip)';
            moreBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                showContextMenu(e, f, moreBtn);
            });
            desktopActs.appendChild(moreBtn);

            const mobileActs = document.createElement('div');
            mobileActs.className = 'mobile-actions';
            const kebab = document.createElement('button');
            kebab.type = 'button';
            kebab.className = 'kebab-btn';
            kebab.textContent = '⋮';
            kebab.addEventListener('click', (e) => {
                e.stopPropagation();
                openMobileActionSheet(f);
            });
            mobileActs.appendChild(kebab);

            tdActions.append(desktopActs, mobileActs);
            tr.append(tdCheck, tdName, tdSize, tdMod, tdPerms, tdActions);
            frag.appendChild(tr);
        });

        tbody.appendChild(frag);
    }

    async function runDeepSearch() {
        const query = $('filter-input').value.trim();
        if (!query) return Toast.show('Type a search term first.', 'warning');

        if (searchAbortController) searchAbortController.abort();
        searchAbortController = new AbortController();

        isSearchMode = true;
        activeSearchQuery = query;
        $('search-results-banner').classList.remove('hidden');
        $('search-results-summary').textContent = `Searching "${query}" in /${currentDir}...`;

        const tbody = $('file-table-body');
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:38px;"><div class="spinner spinner-large" style="margin:0 auto 10px auto;"></div><div style="color:var(--text-muted); font-size:0.87rem;">Searching subfolders...</div></td></tr>';

        try {
            const res = await apiCall('/api/search', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ dir: currentDir, query, maxDepth: 5, maxResults: 200 }),
                signal: searchAbortController.signal
            });
            if (!res) return;
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || 'Search failed.');

            allCurrentFiles = data.results || [];
            const truncText = data.truncated ? ' (truncated — narrow your query)' : '';
            $('search-results-summary').textContent = `Found ${allCurrentFiles.length} match(es) for "${query}" across ${data.visitedDirs || 1} folder(s)${truncText}`;
            applyFilterAndSort();
        } catch (err) {
            if (err.name === 'AbortError') return;
            Toast.show(err.message || 'Search failed.', 'error');
            exitDeepSearch(true);
        }
    }

    function exitDeepSearch(reloadCurrent = true) {
        if (searchAbortController) {
            searchAbortController.abort();
            searchAbortController = null;
        }
        isSearchMode = false;
        activeSearchQuery = '';
        $('search-results-banner').classList.add('hidden');
        if (reloadCurrent) loadFiles(currentDir);
    }

    function navigateUp() {
        if (isSearchMode) return exitDeepSearch(true);
        if (!currentDir) return;
        const parts = currentDir.split('/').filter(Boolean);
        parts.pop();
        loadFiles(parts.join('/'));
    }

    // ==========================================
    // SELECTION & CONTEXT / MOBILE SHEETS
    // ==========================================
    function toggleSelectAll(checked) {
        selectedPaths.clear();
        if (checked) {
            visibleFiles.forEach(f => selectedPaths.add(f.path));
        }
        document.querySelectorAll('.file-cb').forEach(cb => {
            cb.checked = checked;
            const row = cb.closest('.file-row, .file-grid-card');
            if (row) row.classList.toggle('selected', checked);
        });
        updateBulkSelection();
    }

    function updateBulkSelection() {
        const count = selectedPaths.size;
        $('select-all-cb').checked = visibleFiles.length > 0 && count === visibleFiles.length;
        $('bulk-bar').style.display = count > 0 ? 'flex' : 'none';
        if (count > 0) {
            let selBytes = 0;
            visibleFiles.forEach(f => {
                if (selectedPaths.has(f.path) && !f.isDirectory) selBytes += (f.rawSize || 0);
            });
            const sizeTag = selBytes > 0 ? ` (${formatHumanSize(selBytes)})` : '';
            $('bulk-count-text').textContent = `${count} item${count > 1 ? 's' : ''} selected${sizeTag}`;
        }
    }

    function getSelectedPaths() {
        return Array.from(selectedPaths);
    }

    async function duplicateInPlace(f) {
        const parentParts = f.path.split('/').filter(Boolean);
        parentParts.pop();
        const destDir = parentParts.join('/');
        showLoading(`Duplicating ${f.name}...`);
        const res = await apiCall('/api/copy', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths: [f.path], destDir, conflictMode: 'rename' })
        });
        hideLoading();
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            const newName = (data.copied && data.copied[0]) || 'copy';
            Toast.show(`Duplicated as "${newName}".`, 'success');
            invalidateDirCache(destDir);
            loadFiles(currentDir, true);
        } else {
            Toast.show(data.error || 'Failed to duplicate item.', 'error');
        }
    }

    function makeSheetAction(icon, label, danger, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `sheet-action-item ${danger ? 'del-item' : ''}`;
        const ic = document.createElement('span');
        ic.className = 'sheet-action-icon';
        ic.textContent = icon;
        const txt = document.createElement('span');
        txt.textContent = label;
        btn.append(ic, txt);
        btn.addEventListener('click', () => {
            closeMobileActionSheet();
            onClick();
        });
        return btn;
    }

    function openMobileActionSheet(f) {
        const ext = f.ext || getExt(f.name);
        const isDir = f.isDirectory;
        const isMedia = !isDir && MEDIA_EXTS.has(ext);
        const isZip = !isDir && ARCHIVE_EXTS.has(ext);
        const isText = !isDir && isTextFile(f.name, f.category);

        $('sheet-file-icon').textContent = getFileIcon(f);
        $('sheet-file-name').textContent = f.name;
        $('sheet-file-meta').textContent = [isDir ? 'Folder' : formatHumanSize(f.rawSize), f.permissions || ''].filter(Boolean).join(' • ');

        const list = $('sheet-actions-list');
        list.textContent = '';

        if (!isDir) {
            if (isMedia) list.appendChild(makeSheetAction('👁️', 'View Preview', false, () => openMedia(f.path)));
            if (isText) list.appendChild(makeSheetAction('✏️', 'Edit Code', false, () => openEditor(f.path)));
            if (isZip) list.appendChild(makeSheetAction('📦', 'Extract Archive', false, () => executeUnzip(f.path)));
            list.appendChild(makeSheetAction('🗜️', 'Zip on Server', false, () => openSingleZipModal(f.path, f.name)));
            list.appendChild(makeSheetAction('⬇️', 'Download File', false, () => downloadSingle(f.path)));
        } else {
            list.appendChild(makeSheetAction('📂', 'Open Folder', false, () => loadFiles(f.path)));
            list.appendChild(makeSheetAction('🗜️', 'Zip on Server', false, () => openSingleZipModal(f.path, f.name)));
            list.appendChild(makeSheetAction('⬇️', 'Download as Zip', false, () => downloadFolder(f.path)));
        }

        if (isSearchMode && f.parentDir !== undefined) {
            list.appendChild(makeSheetAction('📂', `Open Folder /${f.parentDir}`, false, () => loadFiles(f.parentDir)));
        }
        list.appendChild(makeSheetAction('📑', 'Duplicate', false, () => duplicateInPlace(f)));
        list.appendChild(makeSheetAction('ℹ️', 'Properties & Details', false, () => openPropertiesModal(f)));
        list.appendChild(makeSheetAction('🔐', 'Permissions (chmod)', false, () => openChmodModal(f)));
        list.appendChild(makeSheetAction('🔄', 'Rename', false, () => openSingleRename(f.path, f.name)));
        list.appendChild(makeSheetAction('📋', 'Copy', false, () => copyToClipboard([f.path], 'copy')));
        list.appendChild(makeSheetAction('✂️', 'Cut / Move', false, () => copyToClipboard([f.path], 'move')));
        list.appendChild(makeSheetAction('📂', 'Copy to Folder...', false, () => { copyToClipboard([f.path], 'copy'); openFolderPickerModal(); }));
        list.appendChild(makeSheetAction('🚀', 'Move to Folder...', false, () => { copyToClipboard([f.path], 'move'); openFolderPickerModal(); }));
        list.appendChild(makeSheetAction('🗑️', 'Delete Permanently', true, () => singleDelete(f.path)));

        $('mobile-action-sheet').classList.add('active');
        document.body.style.overflow = 'hidden';
    }

    function closeMobileActionSheet() {
        $('mobile-action-sheet').classList.remove('active');
        document.body.style.overflow = '';
    }

    function makeContextItem(icon, label, danger, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `cm-item ${danger ? 'del-item' : ''}`;
        const ic = document.createElement('span');
        ic.textContent = icon;
        const txt = document.createElement('span');
        txt.textContent = label;
        btn.append(ic, txt);
        btn.addEventListener('click', () => {
            hideContextMenu();
            onClick();
        });
        return btn;
    }

    function addCtxSep(cm) {
        const sep = document.createElement('div');
        sep.className = 'cm-separator';
        cm.appendChild(sep);
    }

    function showContextMenu(e, f, anchorEl = null) {
        const ext = f.ext || getExt(f.name);
        const isDir = f.isDirectory;
        const isMedia = !isDir && MEDIA_EXTS.has(ext);
        const isZip = !isDir && ARCHIVE_EXTS.has(ext);
        const isText = !isDir && isTextFile(f.name, f.category);

        const cm = $('context-menu');
        cm.textContent = '';

        if (!isDir) {
            if (isMedia) cm.appendChild(makeContextItem('👁️', 'View Preview', false, () => openMedia(f.path)));
            if (isText) cm.appendChild(makeContextItem('✏️', 'Edit Code', false, () => openEditor(f.path)));
            if (isZip) cm.appendChild(makeContextItem('📦', 'Extract Archive', false, () => executeUnzip(f.path)));
            if (!isText && !isMedia) cm.appendChild(makeContextItem('📝', 'Open as Text Anyway', false, () => openEditor(f.path, true)));
            cm.appendChild(makeContextItem('🗜️', 'Zip on Server', false, () => openSingleZipModal(f.path, f.name)));
            cm.appendChild(makeContextItem('⬇️', 'Download', false, () => downloadSingle(f.path)));
        } else {
            cm.appendChild(makeContextItem('📂', 'Open Folder', false, () => loadFiles(f.path)));
            cm.appendChild(makeContextItem('🗜️', 'Zip on Server', false, () => openSingleZipModal(f.path, f.name)));
            cm.appendChild(makeContextItem('⬇️', 'Download as Zip', false, () => downloadFolder(f.path)));
        }
        if (isSearchMode && f.parentDir !== undefined) {
            cm.appendChild(makeContextItem('📍', `Open Folder /${f.parentDir}`, false, () => loadFiles(f.parentDir)));
        }

        addCtxSep(cm);
        cm.appendChild(makeContextItem('📑', 'Duplicate', false, () => duplicateInPlace(f)));
        cm.appendChild(makeContextItem('📋', 'Copy', false, () => copyToClipboard([f.path], 'copy')));
        cm.appendChild(makeContextItem('✂️', 'Cut / Move', false, () => copyToClipboard([f.path], 'move')));
        cm.appendChild(makeContextItem('📂', 'Copy to Folder...', false, () => { copyToClipboard([f.path], 'copy'); openFolderPickerModal(); }));
        cm.appendChild(makeContextItem('🔄', 'Rename', false, () => openSingleRename(f.path, f.name)));
        cm.appendChild(makeContextItem('🔐', 'Permissions (chmod)', false, () => openChmodModal(f)));
        cm.appendChild(makeContextItem('ℹ️', 'Properties', false, () => openPropertiesModal(f)));
        addCtxSep(cm);
        cm.appendChild(makeContextItem('🗑️', 'Delete Permanently', true, () => singleDelete(f.path)));

        cm.classList.remove('hidden');
        const mw = cm.offsetWidth || 205;
        const mh = cm.offsetHeight || 280;
        let x = e.clientX;
        let y = e.clientY;
        if (anchorEl) {
            const rect = anchorEl.getBoundingClientRect();
            x = rect.right - mw;
            y = rect.bottom + 4;
        }
        if (x + mw > window.innerWidth) x = window.innerWidth - mw - 10;
        if (y + mh > window.innerHeight) y = window.innerHeight - mh - 10;
        cm.style.left = `${Math.max(10, x)}px`;
        cm.style.top = `${Math.max(10, y)}px`;
    }

    function hideContextMenu() {
        $('context-menu').classList.add('hidden');
    }

    // ==========================================
    // CRUD, CHMOD, PROPERTIES, CLIPBOARD & ZIP
    // ==========================================
    function openSingleRename(path, name) {
        activeRenameTarget = path;
        const input = $('rename-input');
        input.value = name;
        openModal('modal-rename');
        setTimeout(() => {
            input.focus();
            const dot = name.lastIndexOf('.');
            if (dot > 0) input.setSelectionRange(0, dot);
            else input.select();
        }, 80);
    }

    async function submitRename() {
        const newName = $('rename-input').value.trim();
        if (!newName) return Toast.show('Please enter a new name.', 'warning');
        closeModals();

        const tid = TaskManager.add(`Renaming to ${newName}`);
        try {
            const res = await apiCall('/api/rename', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ oldPath: activeRenameTarget, newName })
            });
            if (!res) return;
            const data = await res.json().catch(() => ({}));
            if (res.ok) {
                TaskManager.complete(tid, true, 'Renamed');
                Toast.show(`Renamed to ${newName}`, 'success');
                invalidateDirCache();
                loadFiles(currentDir, true);
            } else {
                TaskManager.complete(tid, false, 'Failed');
                Toast.show(data.error || 'Failed to rename item.', 'error');
            }
        } catch {
            TaskManager.complete(tid, false, 'Error');
            Toast.show('Network error during rename.', 'error');
        }
    }

    function computeBatchRenamedName(oldName, isDir) {
        const find = $('batch-find').value;
        const replace = $('batch-replace').value;
        const prefix = $('batch-prefix').value;
        const suffix = $('batch-suffix').value;

        let name = oldName;
        if (find) {
            name = name.split(find).join(replace);
        }
        const isDot = name.startsWith('.') && name.indexOf('.', 1) === -1;
        const dotIdx = (!isDir && !isDot) ? name.lastIndexOf('.') : -1;
        if (dotIdx > 0) {
            return `${prefix}${name.slice(0, dotIdx)}${suffix}${name.slice(dotIdx)}`;
        }
        return `${prefix}${name}${suffix}`;
    }

    function renderBatchRenamePreview() {
        const box = $('batch-preview-list');
        box.textContent = '';
        batchRenameTargets.forEach(item => {
            const nextName = computeBatchRenamedName(item.name, item.isDirectory);
            const row = document.createElement('div');
            row.className = 'batch-preview-row';
            const oldEl = document.createElement('span');
            oldEl.className = 'batch-preview-old';
            oldEl.textContent = item.name;
            const arrow = document.createElement('span');
            arrow.textContent = '→';
            const newEl = document.createElement('span');
            newEl.className = `batch-preview-new ${nextName === item.name ? 'unchanged' : ''}`;
            newEl.textContent = nextName;
            row.append(oldEl, arrow, newEl);
            box.appendChild(row);
        });
    }

    function openBatchRenameModal() {
        const paths = getSelectedPaths();
        if (!paths.length) return Toast.show('Select items to rename.', 'warning');
        batchRenameTargets = visibleFiles.filter(f => paths.includes(f.path));
        $('batch-find').value = '';
        $('batch-replace').value = '';
        $('batch-prefix').value = '';
        $('batch-suffix').value = '';
        renderBatchRenamePreview();
        openModal('modal-batch-rename');
    }

    async function submitBatchRename() {
        const ops = batchRenameTargets
            .map(item => ({ oldPath: item.path, oldName: item.name, newName: computeBatchRenamedName(item.name, item.isDirectory).trim() }))
            .filter(o => o.newName && o.newName !== o.oldName);
        if (!ops.length) return Toast.show('No filename changes to apply.', 'warning');
        closeModals();

        const tid = TaskManager.add(`Batch renaming ${ops.length} item(s)`);
        let okCount = 0;
        let failCount = 0;
        for (const op of ops) {
            const res = await apiCall('/api/rename', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ oldPath: op.oldPath, newName: op.newName })
            });
            if (res && res.ok) okCount++;
            else failCount++;
        }
        TaskManager.complete(tid, failCount === 0, `${okCount} renamed${failCount ? `, ${failCount} failed` : ''}`);
        Toast.show(`Batch rename: ${okCount} renamed${failCount ? `, ${failCount} failed` : ''}.`, failCount ? 'warning' : 'success');
        invalidateDirCache();
        loadFiles(currentDir, true);
    }

    function openCreateModal(type) {
        createType = type;
        $('create-modal-title').textContent = type === 'file' ? '📄 Create New File' : '📁 Create New Folder';
        $('create-modal-label').textContent = type === 'file' ? 'Filename (e.g. index.php, style.css)' : 'Folder Name';
        const input = $('create-input');
        input.value = '';
        openModal('modal-create');
        setTimeout(() => input.focus(), 80);
    }

    async function submitCreate() {
        const name = $('create-input').value.trim();
        if (!name) return Toast.show('Please enter a valid name.', 'warning');
        closeModals();

        const targetPath = (currentDir ? `${currentDir}/` : '') + name;
        showLoading(`Creating ${createType}...`);
        const endpoint = createType === 'file' ? '/api/create-file' : '/api/mkdir';
        const body = createType === 'file' ? { file: targetPath, content: '' } : { dir: targetPath };

        const res = await apiCall(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        hideLoading();
        if (!res) return;

        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            Toast.show(`${createType === 'file' ? 'File' : 'Folder'} "${name}" created.`, 'success');
            invalidateDirCache(currentDir);
            loadFiles(currentDir, true);
        } else {
            Toast.show(data.error || `Failed to create ${createType}.`, 'error');
        }
    }

    async function singleDelete(path) {
        const confirmed = await confirmDialog({
            title: 'Permanently Delete',
            message: `Permanently delete "${path}"? This cannot be undone.`,
            confirmText: 'Delete Permanently',
            danger: true
        });
        if (!confirmed) return;

        const tid = TaskManager.add(`Deleting ${path}`);
        const res = await apiCall('/api/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths: [path] })
        });
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Deleted');
            Toast.show('Item deleted.', 'success');
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || 'Failed to delete item.', 'error');
        }
    }

    async function bulkDelete() {
        const paths = getSelectedPaths();
        if (!paths.length) return;
        const confirmed = await confirmDialog({
            title: 'Bulk Delete',
            message: `Permanently delete ${paths.length} selected item(s)? This cannot be undone.`,
            confirmText: `Delete ${paths.length} Items`,
            danger: true
        });
        if (!confirmed) return;

        const tid = TaskManager.add(`Deleting ${paths.length} item(s)`);
        const res = await apiCall('/api/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths })
        });
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Deleted');
            Toast.show(`${paths.length} item(s) deleted.`, 'success');
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || 'Failed to delete selected items.', 'error');
        }
    }

    // Permissions (chmod)
    function syncChmodCheckboxesFromOctal(octal) {
        const clean = String(octal || '').trim();
        const pad = clean.length === 4 ? clean.slice(1) : clean.padStart(3, '0');
        const scopes = ['owner', 'group', 'public'];
        scopes.forEach((scope, idx) => {
            const val = parseInt(pad[idx], 10) || 0;
            document.querySelectorAll(`.chmod-cb[data-scope="${scope}"]`).forEach(cb => {
                cb.checked = Boolean(val & parseInt(cb.dataset.bit, 10));
            });
        });
    }

    function syncOctalFromChmodCheckboxes() {
        const scopes = ['owner', 'group', 'public'];
        const octal = scopes.map(scope => {
            let sum = 0;
            document.querySelectorAll(`.chmod-cb[data-scope="${scope}"]:checked`).forEach(cb => {
                sum += parseInt(cb.dataset.bit, 10);
            });
            return sum;
        }).join('');
        $('chmod-octal-input').value = octal;
    }

    function openChmodModal(f) {
        activeChmodTarget = f;
        $('chmod-target-label').textContent = `/${f.path}`;
        const initial = f.permissions || (f.isDirectory ? '755' : '644');
        $('chmod-octal-input').value = initial;
        syncChmodCheckboxesFromOctal(initial);
        $('chmod-recursive').checked = false;
        $('chmod-recursive-wrap').classList.toggle('hidden', !f.isDirectory);
        openModal('modal-chmod');
    }

    async function submitChmod() {
        if (!activeChmodTarget) return;
        const mode = $('chmod-octal-input').value.trim();
        if (!/^[0-7]{3,4}$/.test(mode)) {
            return Toast.show('Enter a valid 3- or 4-digit octal mode (e.g. 644 or 755).', 'warning');
        }
        const recursive = activeChmodTarget.isDirectory && $('chmod-recursive').checked;
        closeModals();
        showLoading('Updating permissions...');

        const res = await apiCall('/api/chmod', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: activeChmodTarget.path, mode, recursive })
        });
        hideLoading();
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            Toast.show(`Permissions set to ${data.mode} (${data.updated} item(s) updated).`, 'success');
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            Toast.show(data.error || 'Failed to update permissions.', 'error');
        }
    }

    // Properties modal
    function openPropertiesModal(f) {
        activePropItem = f;
        $('props-modal-title').textContent = `${getFileIcon(f)} ${f.name}`;
        const body = $('props-list-body');
        body.textContent = '';

        const rows = [
            ['Full Remote Path', `/${f.path}`],
            ['Type', f.isDirectory ? 'Directory / Folder' : (f.category ? f.category.toUpperCase() : 'File')],
            ['Size', f.isDirectory ? 'Folder' : `${formatHumanSize(f.rawSize)} (${(f.rawSize || 0).toLocaleString()} bytes)`],
            ['Modified', formatDate(f.modifyTime)],
            ['Permissions', f.permissions ? `${f.permissions} (${f.permissionsStr || ''})` : 'Unavailable']
        ];

        rows.forEach(([label, val]) => {
            const row = document.createElement('div');
            row.className = 'props-row';
            const l = document.createElement('span');
            l.className = 'props-label';
            l.textContent = label;
            const v = document.createElement('span');
            v.className = 'props-val';
            v.textContent = val;
            row.append(l, v);
            body.appendChild(row);
        });

        openModal('modal-properties');
    }

    // Clipboard & Folder Picker
    function copyToClipboard(paths, action) {
        if (!paths || !paths.length) return Toast.show('No items selected.', 'warning');
        appClipboard = { action, paths: [...paths], sourceDir: currentDir };
        renderClipboardBar();
        Toast.show(`${paths.length} item(s) ${action === 'copy' ? 'copied' : 'cut for move'}.`, 'info');
    }

    function renderClipboardBar() {
        const bar = $('clipboard-bar');
        if (!appClipboard || !appClipboard.paths.length) {
            bar.classList.add('hidden');
            return;
        }
        bar.classList.remove('hidden');
        const isCopy = appClipboard.action === 'copy';
        $('clipboard-icon-indicator').textContent = isCopy ? '📋' : '✂️';
        $('clipboard-action-badge').textContent = isCopy ? 'Copy' : 'Cut / Move';
        $('clipboard-action-badge').className = `clipboard-action-tag ${isCopy ? 'tag-copy' : 'tag-move'}`;

        const names = appClipboard.paths.map(p => p.split('/').filter(Boolean).pop() || p);
        $('clipboard-count-text').textContent = names.length === 1
            ? names[0]
            : (names.length === 2 ? `${names[0]}, ${names[1]}` : `${names[0]}, ${names[1]} (+${names.length - 2} more)`);
        $('clipboard-dest-text').textContent = currentDir ? `/${currentDir}` : '/ (Root)';
    }

    function clearClipboard() {
        appClipboard = null;
        renderClipboardBar();
    }

    async function executePaste(destDirOverride) {
        if (!appClipboard || !appClipboard.paths.length) return Toast.show('Clipboard is empty.', 'warning');
        const destDir = destDirOverride !== undefined ? destDirOverride : currentDir;
        const { action, paths } = appClipboard;
        const conflictMode = $('conflict-mode').value || 'overwrite';

        showLoading(`${action === 'copy' ? 'Copying' : 'Moving'} ${paths.length} item(s)...`);
        const tid = TaskManager.add(`${action === 'copy' ? 'Copying' : 'Moving'} ${paths.length} item(s)`);

        const res = await apiCall(`/api/${action}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths, destDir, conflictMode })
        });
        hideLoading();
        if (!res) return;

        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Done');
            const summary = [];
            const movedCount = (data.copied || data.moved || []).length;
            summary.push(`${movedCount} ${action === 'copy' ? 'copied' : 'moved'}`);
            if (data.renamed && data.renamed.length) summary.push(`${data.renamed.length} renamed`);
            if (data.skipped && data.skipped.length) summary.push(`${data.skipped.length} skipped`);
            Toast.show(summary.join(', '), 'success');
            appClipboard = null;
            renderClipboardBar();
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || `Failed to ${action} items.`, 'error');
        }
    }

    async function openFolderPickerModal() {
        if (!appClipboard || !appClipboard.paths.length) return Toast.show('No items in clipboard.', 'warning');
        pickerCurrentDir = currentDir || '';
        pickerSelectedDir = currentDir || '';
        $('picker-action-label').textContent = appClipboard.action === 'copy' ? 'Copy' : 'Move';
        $('picker-items-count').textContent = `${appClipboard.paths.length} item(s)`;
        openModal('modal-folder-picker');
        await loadPickerDirectory(pickerCurrentDir);
    }

    async function loadPickerDirectory(dir) {
        pickerCurrentDir = dir ? dir.replace(/^\/+/, '') : '';
        pickerSelectedDir = pickerCurrentDir;
        $('picker-selected-path').textContent = pickerCurrentDir ? `/${pickerCurrentDir}` : '/ (Root)';

        // Crumbs
        const crumbs = $('picker-crumbs');
        crumbs.textContent = '';
        const root = document.createElement('span');
        root.className = `crumb-pill ${!pickerCurrentDir ? 'active' : ''}`;
        root.textContent = '🏠 Root';
        root.addEventListener('click', () => loadPickerDirectory(''));
        crumbs.appendChild(root);
        if (pickerCurrentDir) {
            const parts = pickerCurrentDir.split('/').filter(Boolean);
            let acc = '';
            parts.forEach((p, idx) => {
                acc += (idx > 0 ? '/' : '') + p;
                const dest = acc;
                const sep = document.createElement('span');
                sep.className = 'crumb-sep';
                sep.textContent = '›';
                const pill = document.createElement('span');
                pill.className = `crumb-pill ${idx === parts.length - 1 ? 'active' : ''}`;
                pill.textContent = p;
                pill.addEventListener('click', () => loadPickerDirectory(dest));
                crumbs.append(sep, pill);
            });
        }

        const listEl = $('folder-picker-list');
        listEl.innerHTML = '<div style="text-align:center; padding:24px; color:var(--text-muted);"><div class="spinner" style="margin:0 auto 8px auto;"></div><span>Loading folders...</span></div>';

        const cached = dirCache.get(pickerCurrentDir);
        let files;
        if (cached && (Date.now() - cached.ts < DIR_CACHE_TTL_MS)) {
            files = cached.files;
        } else {
            const res = await apiCall(`/api/files?dir=${encodeURIComponent(pickerCurrentDir)}`);
            if (!res || !res.ok) {
                listEl.textContent = 'Failed to load folders.';
                return;
            }
            const data = await res.json();
            files = data.files || [];
            dirCache.set(pickerCurrentDir, { files, ts: Date.now() });
        }

        const folders = files.filter(f => f.isDirectory);
        listEl.textContent = '';

        if (pickerCurrentDir) {
            const up = document.createElement('div');
            up.className = 'folder-picker-item';
            up.textContent = '⬆️ .. (Parent Folder)';
            up.addEventListener('click', () => {
                const parts = pickerCurrentDir.split('/').filter(Boolean);
                parts.pop();
                loadPickerDirectory(parts.join('/'));
            });
            listEl.appendChild(up);
        }

        if (!folders.length) {
            const empty = document.createElement('div');
            empty.style.cssText = 'text-align:center; padding:20px; color:var(--text-muted); font-size:0.86rem;';
            empty.textContent = 'No subfolders here. Click "Paste in This Folder".';
            listEl.appendChild(empty);
            return;
        }

        folders.forEach(f => {
            const row = document.createElement('div');
            row.className = 'folder-picker-item';
            const left = document.createElement('div');
            left.className = 'folder-picker-item-left';
            const icon = document.createElement('span');
            icon.textContent = '📁';
            const name = document.createElement('span');
            name.textContent = f.name;
            left.append(icon, name);
            const arrow = document.createElement('span');
            arrow.textContent = '›';
            arrow.style.color = 'var(--text-muted)';
            row.append(left, arrow);
            row.addEventListener('click', () => loadPickerDirectory(f.path));
            listEl.appendChild(row);
        });
    }

    async function createSubfolderInPicker() {
        const folderName = window.prompt('Enter new subfolder name:');
        if (!folderName || !folderName.trim()) return;
        const newPath = (pickerCurrentDir ? `${pickerCurrentDir}/` : '') + folderName.trim();
        showLoading('Creating subfolder...');
        const res = await apiCall('/api/mkdir', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ dir: newPath })
        });
        hideLoading();
        if (res && res.ok) {
            invalidateDirCache(pickerCurrentDir);
            Toast.show(`Created "${folderName.trim()}"`, 'success');
            loadPickerDirectory(newPath);
        } else {
            Toast.show('Failed to create subfolder.', 'error');
        }
    }

    // Zip / Unzip / Download
    function openBulkZipModal() {
        const paths = getSelectedPaths();
        if (!paths.length) return Toast.show('Select at least one item to zip.', 'warning');
        activeZipTargets = paths;
        let defName = `archive_${Math.floor(Date.now() / 1000)}.zip`;
        if (paths.length === 1) {
            const base = paths[0].split('/').filter(Boolean).pop() || 'archive';
            defName = `${base.replace(/\.[^/.]+$/, '') || base}.zip`;
        }
        $('zip-name-input').value = defName;
        $('zip-modal-subtitle').textContent = `Compressing ${paths.length} selected item(s) into /${currentDir}`;
        openModal('modal-zip');
        setTimeout(() => $('zip-name-input').select(), 80);
    }

    function openSingleZipModal(path, name) {
        activeZipTargets = [path];
        $('zip-name-input').value = `${(name || 'archive').replace(/\.[^/.]+$/, '') || name}.zip`;
        $('zip-modal-subtitle').textContent = `Compressing "${name}" into /${currentDir}`;
        openModal('modal-zip');
        setTimeout(() => $('zip-name-input').select(), 80);
    }

    async function submitZip() {
        let zipName = $('zip-name-input').value.trim();
        if (!zipName) return Toast.show('Please enter an archive name.', 'warning');
        if (!zipName.toLowerCase().endsWith('.zip')) zipName += '.zip';
        closeModals();

        const paths = activeZipTargets && activeZipTargets.length ? activeZipTargets : getSelectedPaths();
        activeZipTargets = null;
        if (!paths.length) return;

        const tid = TaskManager.add(`Creating ${zipName}`);
        const res = await apiCall('/api/zip', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ paths, currentDir, zipName })
        });
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Created');
            Toast.show(`Archive "${zipName}" created.`, 'success');
            invalidateDirCache(currentDir);
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || 'Failed to create zip archive.', 'error');
        }
    }

    async function executeUnzip(zipPath) {
        const confirmed = await confirmDialog({
            title: 'Extract Archive',
            message: `Extract "${zipPath}" into /${currentDir || ''}?`,
            confirmText: 'Extract Archive'
        });
        if (!confirmed) return;

        const tid = TaskManager.add(`Extracting ${zipPath}`);
        const res = await apiCall('/api/unzip', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ zipPath, destDir: currentDir })
        });
        if (!res) return;
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            TaskManager.complete(tid, true, 'Extracted');
            Toast.show('Archive extracted.', 'success');
            invalidateDirCache();
            loadFiles(currentDir, true);
        } else {
            TaskManager.complete(tid, false, 'Failed');
            Toast.show(data.error || 'Failed to extract archive.', 'error');
        }
    }

    function downloadSingle(path) {
        window.location.href = `/api/download?path=${encodeURIComponent(path)}&single=true`;
        Toast.show('Download started.', 'info');
    }

    function downloadFolder(path) {
        window.location.href = `/api/download?path=${encodeURIComponent(path)}&single=false`;
        Toast.show('Streaming zip download...', 'info');
    }

    function bulkDownload() {
        const paths = getSelectedPaths();
        if (!paths.length) return Toast.show('Select at least one item to download.', 'warning');
        window.location.href = `/api/download?path=${encodeURIComponent(paths.join(','))}&single=false`;
        Toast.show(`Streaming zip download (${paths.length} items)...`, 'info');
    }

    // ==========================================
    // UPLOADS (FILES, FOLDERS & CANCEL)
    // ==========================================
    function uploadFiles(fileList, isFolder = false) {
        if (!fileList || fileList.length === 0) return;
        const files = Array.from(fileList);
        const totalBytes = files.reduce((acc, f) => acc + f.size, 0);
        const totalLabel = formatHumanSize(totalBytes);
        const conflictMode = $('conflict-mode').value || 'overwrite';

        const xhr = new XMLHttpRequest();
        const tid = TaskManager.add(`Uploading ${files.length} file(s) [${totalLabel}]`, {
            hasProgress: true,
            onCancel: () => xhr.abort()
        });

        const formData = new FormData();
        formData.append('dir', currentDir);
        formData.append('conflictMode', conflictMode);

        const relPaths = files.map(f => (isFolder && f.webkitRelativePath) ? f.webkitRelativePath : f.name);
        if (isFolder) formData.append('relativePaths', JSON.stringify(relPaths));
        files.forEach(f => formData.append('files', f));

        const startTime = Date.now();
        xhr.upload.addEventListener('progress', (e) => {
            if (!e.lengthComputable) return;
            const pct = Math.round((e.loaded / e.total) * 100);
            const elapsed = (Date.now() - startTime) / 1000;
            const speed = elapsed > 0 ? formatHumanSize(e.loaded / elapsed) + '/s' : '';
            const status = pct === 100 ? 'Transferring to remote server...' : `${formatHumanSize(e.loaded)} / ${totalLabel} (${speed})`;
            TaskManager.updateProgress(tid, pct, status);
        });

        xhr.addEventListener('load', () => {
            if (xhr.status === 401) {
                TaskManager.complete(tid, false, 'Session expired');
                return handleSessionTimeout();
            }
            if (xhr.status >= 200 && xhr.status < 300) {
                const data = JSON.parse(xhr.responseText || '{}');
                const parts = [`${(data.uploaded || []).length} uploaded`];
                if (data.renamed && data.renamed.length) parts.push(`${data.renamed.length} renamed`);
                if (data.skipped && data.skipped.length) parts.push(`${data.skipped.length} skipped`);
                TaskManager.updateProgress(tid, 100, parts.join(', '));
                TaskManager.complete(tid, true, parts.join(', '));
                Toast.show(`Upload done: ${parts.join(', ')}.`, 'success');
                invalidateDirCache();
                loadFiles(currentDir, true);
            } else {
                let errMsg = `Upload failed (${xhr.status})`;
                try {
                    const parsed = JSON.parse(xhr.responseText);
                    if (parsed && parsed.error) errMsg = parsed.error;
                } catch { }
                TaskManager.complete(tid, false, 'Failed');
                Toast.show(errMsg, 'error');
            }
        });

        xhr.addEventListener('abort', () => {
            TaskManager.complete(tid, false, 'Canceled');
            Toast.show('Upload canceled.', 'info');
        });

        xhr.addEventListener('error', () => {
            TaskManager.complete(tid, false, 'Network Error');
            Toast.show('Network error during upload.', 'error');
        });

        xhr.open('POST', '/api/upload');
        xhr.setRequestHeader('X-Requested-With', 'FTPManager');
        xhr.send(formData);
    }

    // ==========================================
    // LAZY-LOADED MULTI-TAB ACE EDITOR
    // ==========================================
    async function ensureAceEditor() {
        if (aceInstance) return aceInstance;
        if (!aceLoadPromise) {
            aceLoadPromise = (async () => {
                await loadScriptOnce(`${ACE_BASE}/ace.js`);
                await Promise.all([
                    loadScriptOnce(`${ACE_BASE}/ext-searchbox.js`),
                    loadScriptOnce(`${ACE_BASE}/ext-modelist.js`)
                ]);
                window.ace.config.set('basePath', ACE_BASE);
                const ed = window.ace.edit('editor');
                const effective = currentTheme === 'auto'
                    ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
                    : currentTheme;
                ed.setTheme(effective === 'light' ? 'ace/theme/chrome' : 'ace/theme/monokai');
                ed.setOptions({
                    fontSize: `${editorFontSize}px`,
                    showPrintMargin: false,
                    wrap: isWordWrap,
                    tabSize: editorTabSize,
                    enableMobileMenu: false
                });
                ed.commands.addCommand({ name: 'save', bindKey: { win: 'Ctrl-S', mac: 'Cmd-S' }, exec: () => saveCode(false) });
                ed.commands.addCommand({ name: 'undoCustom', bindKey: { win: 'Ctrl-Z', mac: 'Cmd-Z' }, exec: () => editorUndo() });
                ed.commands.addCommand({ name: 'redoCustom', bindKey: { win: 'Ctrl-Y|Ctrl-Shift-Z', mac: 'Cmd-Shift-Z|Cmd-Y' }, exec: () => editorRedo() });
                ed.commands.addCommand({ name: 'gotoCustom', bindKey: { win: 'Ctrl-G', mac: 'Cmd-G' }, exec: () => promptGotoLine() });
                aceInstance = ed;
                return ed;
            })();
        }
        return aceLoadPromise;
    }

    function getActiveTab() {
        return editorTabs.find(t => t.path === activeTabPath) || null;
    }

    function syncActiveEditorChrome() {
        const tab = getActiveTab();
        if (!tab || !aceInstance) return;
        $('editor-filename').textContent = tab.path;
        $('editor-dirty-indicator').classList.toggle('hidden', !tab.isDirty);
        $('editor-mode-badge').textContent = `Mode: ${tab.modeLabel}`;
        $('editor-file-size').textContent = `Size: ${formatHumanSize(tab.sizeBytes)}`;
        const pos = aceInstance.getCursorPosition();
        const posText = `Ln ${pos.row + 1}, Col ${pos.column + 1}`;
        $('editor-cursor-pos').textContent = posText;
        $('quick-strip-pos').textContent = posText;

        const um = tab.session.getUndoManager();
        const hasUndo = um ? um.hasUndo() : false;
        const hasRedo = um ? um.hasRedo() : false;
        document.querySelectorAll('.btn-editor-undo').forEach(b => { b.disabled = !hasUndo; });
        document.querySelectorAll('.btn-editor-redo').forEach(b => { b.disabled = !hasRedo; });

        const wrapText = `Wrap: ${isWordWrap ? 'ON' : 'Off'}`;
        $('wrap-toggle-btn').textContent = wrapText;
        $('m-wrap-status').textContent = wrapText;
        $('tabsize-toggle-btn').textContent = `Tab: ${editorTabSize}`;
        $('m-tabsize-status').textContent = `Tab Size: ${editorTabSize}`;
    }

    function renderEditorTabs() {
        const bar = $('editor-tabs-bar');
        bar.textContent = '';
        editorTabs.forEach(tab => {
            const el = document.createElement('div');
            el.className = `editor-tab ${tab.path === activeTabPath ? 'active' : ''}`;
            el.title = tab.path;

            const name = document.createElement('span');
            name.className = 'editor-tab-name';
            name.textContent = tab.name;

            el.appendChild(name);
            if (tab.isDirty) {
                const dot = document.createElement('span');
                dot.className = 'editor-tab-dirty';
                dot.textContent = '●';
                el.appendChild(dot);
            }

            const closeBtn = document.createElement('button');
            closeBtn.type = 'button';
            closeBtn.className = 'editor-tab-close';
            closeBtn.textContent = '✕';
            closeBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                closeEditorTab(tab.path);
            });
            el.appendChild(closeBtn);

            el.addEventListener('click', () => activateEditorTab(tab.path));
            bar.appendChild(el);
        });
    }

    function activateEditorTab(path) {
        const tab = editorTabs.find(t => t.path === path);
        if (!tab || !aceInstance) return;
        activeTabPath = path;
        aceInstance.setSession(tab.session);
        aceInstance.resize();
        renderEditorTabs();
        syncActiveEditorChrome();
        aceInstance.focus();
    }

    async function openEditor(path, forceText = false) {
        const name = path.split('/').pop() || path;
        if (!forceText && !isTextFile(name, '')) {
            const existing = allCurrentFiles.find(f => f.path === path) || { path, name, isDirectory: false, rawSize: 0 };
            return promptBinaryActions(existing);
        }

        const existingTab = editorTabs.find(t => t.path === path);
        if (existingTab) {
            showEditorContainer();
            activateEditorTab(path);
            return;
        }

        showLoading('Loading editor & file...');
        try {
            const [ed, res] = await Promise.all([
                ensureAceEditor(),
                apiCall(`/api/read?file=${encodeURIComponent(path)}`)
            ]);
            hideLoading();
            if (!res) return;
            const data = await res.json().catch(() => ({}));
            if (!res.ok) return Toast.show(data.error || 'Failed to read file.', 'error');

            const modelist = window.ace.require('ace/ext/modelist');
            const mode = modelist.getModeForPath(path).mode;
            const session = window.ace.createEditSession(data.content, mode);
            session.setUseWrapMode(isWordWrap);
            session.setTabSize(editorTabSize);
            const um = new window.ace.UndoManager();
            session.setUndoManager(um);
            um.markClean();

            const tab = {
                path,
                name,
                session,
                sizeBytes: data.size !== undefined ? data.size : data.content.length,
                modeLabel: mode.split('/').pop().toUpperCase(),
                isDirty: false
            };

            session.on('change', () => {
                const mgr = session.getUndoManager();
                tab.isDirty = mgr ? !mgr.isClean() : true;
                renderEditorTabs();
                if (activeTabPath === tab.path) syncActiveEditorChrome();
            });
            session.selection.on('changeCursor', () => {
                if (activeTabPath === tab.path) syncActiveEditorChrome();
            });

            editorTabs.push(tab);
            showEditorContainer();
            ed.setFontSize(`${editorFontSize}px`);
            activateEditorTab(path);
        } catch (err) {
            hideLoading();
            Toast.show(err.message || 'Could not open editor.', 'error');
        }
    }

    function showEditorContainer() {
        $('explorer-view').classList.add('hidden');
        $('media-view').classList.add('hidden');
        $('editor-view').classList.remove('hidden');
        $('app-main-header').classList.add('editor-active-hide');
    }

    async function saveCode(closeTabAfter) {
        const tab = getActiveTab();
        if (!tab) return;
        const content = tab.session.getValue();

        showLoading(`Saving ${tab.name}...`);
        const res = await apiCall('/api/save', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ file: tab.path, content })
        });
        hideLoading();
        if (!res) return;

        const data = await res.json().catch(() => ({}));
        if (res.ok) {
            const um = tab.session.getUndoManager();
            if (um) um.markClean();
            tab.isDirty = false;
            tab.sizeBytes = data.size !== undefined ? data.size : content.length;
            renderEditorTabs();
            syncActiveEditorChrome();
            invalidateDirCache();
            Toast.show(`Saved "${tab.name}".`, 'success');
            if (closeTabAfter) {
                await closeEditorTab(tab.path);
            }
        } else {
            Toast.show(data.error || 'Failed to save file.', 'error', 5000);
        }
    }

    async function closeEditorTab(path) {
        const idx = editorTabs.findIndex(t => t.path === path);
        if (idx < 0) return;
        const tab = editorTabs[idx];
        if (tab.isDirty) {
            const ok = await confirmDialog({
                title: 'Unsaved Changes',
                message: `Discard unsaved changes in "${tab.name}"?`,
                confirmText: 'Discard',
                danger: true
            });
            if (!ok) return;
        }
        editorTabs.splice(idx, 1);
        if (editorTabs.length === 0) {
            activeTabPath = null;
            returnToExplorer();
        } else if (activeTabPath === path) {
            const next = editorTabs[Math.min(idx, editorTabs.length - 1)];
            activateEditorTab(next.path);
        } else {
            renderEditorTabs();
        }
    }

    function returnToExplorer() {
        $('editor-view').classList.add('hidden');
        $('media-view').classList.add('hidden');
        $('media-stage').textContent = '';
        $('explorer-view').classList.remove('hidden');
        $('app-main-header').classList.remove('editor-active-hide');
    }

    function editorUndo() {
        const tab = getActiveTab();
        if (!tab || !aceInstance) return;
        const um = tab.session.getUndoManager();
        if (um && um.hasUndo()) {
            um.undo();
            aceInstance.focus();
            syncActiveEditorChrome();
        }
    }

    function editorRedo() {
        const tab = getActiveTab();
        if (!tab || !aceInstance) return;
        const um = tab.session.getUndoManager();
        if (um && um.hasRedo()) {
            um.redo();
            aceInstance.focus();
            syncActiveEditorChrome();
        }
    }

    function adjustFontSize(delta) {
        editorFontSize = Math.max(10, Math.min(26, editorFontSize + delta));
        localStorage.setItem('ftp_editor_font_size', String(editorFontSize));
        if (aceInstance) aceInstance.setFontSize(`${editorFontSize}px`);
    }

    function toggleWordWrap() {
        isWordWrap = !isWordWrap;
        localStorage.setItem('ftp_editor_wrap', String(isWordWrap));
        editorTabs.forEach(t => t.session.setUseWrapMode(isWordWrap));
        syncActiveEditorChrome();
    }

    function toggleTabSize() {
        editorTabSize = editorTabSize === 4 ? 2 : 4;
        localStorage.setItem('ftp_editor_tab_size', String(editorTabSize));
        editorTabs.forEach(t => t.session.setTabSize(editorTabSize));
        if (aceInstance) aceInstance.setOption('tabSize', editorTabSize);
        syncActiveEditorChrome();
        Toast.show(`Tab size set to ${editorTabSize} spaces.`, 'info', 2000);
    }

    function promptGotoLine() {
        const tab = getActiveTab();
        if (!tab || !aceInstance) return;
        const maxLine = tab.session.getLength();
        const raw = window.prompt(`Jump to line (1 - ${maxLine}):`);
        if (!raw) return;
        const line = parseInt(raw, 10);
        if (!Number.isInteger(line) || line < 1) return;
        aceInstance.gotoLine(Math.min(line, maxLine), 0, true);
        aceInstance.focus();
    }

    // ==========================================
    // MEDIA VIEWER & BINARY INTERCEPTORS
    // ==========================================
    function renderActiveMedia() {
        const path = mediaList[mediaIndex];
        if (!path) return;
        $('media-title').textContent = path;
        $('media-counter').textContent = mediaList.length > 1 ? `${mediaIndex + 1} / ${mediaList.length}` : '';
        $('btn-media-prev').disabled = mediaList.length <= 1;
        $('btn-media-next').disabled = mediaList.length <= 1;

        const ext = getExt(path);
        const stage = $('media-stage');
        stage.textContent = '';
        const url = `/api/stream?file=${encodeURIComponent(path)}`;

        if (['mp4', 'webm', 'ogv', 'mov', 'm4v'].includes(ext)) {
            const v = document.createElement('video');
            v.src = url;
            v.controls = true;
            v.autoplay = true;
            stage.appendChild(v);
        } else if (['mp3', 'wav', 'ogg', 'oga', 'opus', 'flac', 'aac', 'm4a'].includes(ext)) {
            const a = document.createElement('audio');
            a.src = url;
            a.controls = true;
            a.style.cssText = 'width:100%; max-width:520px;';
            stage.appendChild(a);
        } else {
            const img = document.createElement('img');
            img.src = url;
            img.alt = path;
            img.title = 'Click to zoom in / out';
            img.addEventListener('click', () => img.classList.toggle('zoomed'));
            stage.appendChild(img);
        }
    }

    function openMedia(path) {
        mediaList = visibleFiles.filter(f => !f.isDirectory && MEDIA_EXTS.has(f.ext || getExt(f.name))).map(f => f.path);
        mediaIndex = mediaList.indexOf(path);
        if (mediaIndex < 0) {
            mediaList = [path];
            mediaIndex = 0;
        }
        $('explorer-view').classList.add('hidden');
        $('editor-view').classList.add('hidden');
        $('media-view').classList.remove('hidden');
        $('app-main-header').classList.add('editor-active-hide');
        renderActiveMedia();
    }

    function stepMedia(delta) {
        if (mediaList.length <= 1) return;
        mediaIndex = (mediaIndex + delta + mediaList.length) % mediaList.length;
        renderActiveMedia();
    }

    function promptArchiveActions(f) {
        $('binary-modal-title').textContent = '🗜️ Compressed Archive';
        $('binary-modal-text').textContent = `"${f.path}" is an archive. Extract it directly on the server or download it.`;
        const acts = $('binary-modal-actions');
        acts.textContent = '';

        const c = document.createElement('button');
        c.type = 'button'; c.className = 'btn btn-secondary'; c.textContent = 'Cancel';
        c.addEventListener('click', closeModals);

        const ex = document.createElement('button');
        ex.type = 'button'; ex.className = 'btn btn-info'; ex.textContent = '📦 Extract on Server';
        ex.addEventListener('click', () => { closeModals(); executeUnzip(f.path); });

        const dl = document.createElement('button');
        dl.type = 'button'; dl.className = 'btn btn-primary'; dl.textContent = '⬇️ Download';
        dl.addEventListener('click', () => { closeModals(); downloadSingle(f.path); });

        acts.append(c, ex, dl);
        openModal('modal-binary-file');
    }

    function promptBinaryActions(f) {
        $('binary-modal-title').textContent = '📦 Unrecognized / Binary File';
        $('binary-modal-text').textContent = `"${f.path}" is not recognized as a text file. You can download it, or force-open it in the editor if it contains plain text.`;
        const acts = $('binary-modal-actions');
        acts.textContent = '';

        const c = document.createElement('button');
        c.type = 'button'; c.className = 'btn btn-secondary'; c.textContent = 'Cancel';
        c.addEventListener('click', closeModals);

        const ot = document.createElement('button');
        ot.type = 'button'; ot.className = 'btn btn-warning'; ot.textContent = '📝 Open as Text';
        ot.addEventListener('click', () => { closeModals(); openEditor(f.path, true); });

        const dl = document.createElement('button');
        dl.type = 'button'; dl.className = 'btn btn-primary'; dl.textContent = '⬇️ Download';
        dl.addEventListener('click', () => { closeModals(); downloadSingle(f.path); });

        acts.append(c, ot, dl);
        openModal('modal-binary-file');
    }

    // ==========================================
    // EVENT BINDINGS & KEYBOARD SHORTCUTS
    // ==========================================
    function bindEvents() {
        // Activity listeners for real idle timeout
        ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll'].forEach(evt => {
            document.addEventListener(evt, recordActivity, { passive: true });
        });

        // Theme menus
        $('auth-theme-btn').addEventListener('click', () => $('auth-theme-menu').classList.toggle('hidden'));
        $('theme-btn').addEventListener('click', () => $('theme-menu').classList.toggle('hidden'));
        document.querySelectorAll('[data-theme-choice]').forEach(el => {
            el.addEventListener('click', () => {
                applyTheme(el.dataset.themeChoice);
                $('auth-theme-menu').classList.add('hidden');
                $('theme-menu').classList.add('hidden');
            });
        });

        // Show/hide password toggles
        document.querySelectorAll('[data-toggle-password]').forEach(btn => {
            btn.addEventListener('click', () => {
                const inp = $(btn.dataset.togglePassword);
                if (!inp) return;
                const showing = inp.type === 'text';
                inp.type = showing ? 'password' : 'text';
                btn.textContent = showing ? '👁️' : '🙈';
            });
        });

        // Close modal buttons
        document.querySelectorAll('[data-close-modals]').forEach(btn => btn.addEventListener('click', closeModals));

        // Vault auth
        $('vault-unlock-btn').addEventListener('click', unlockVault);
        $('master-password').addEventListener('keydown', (e) => { if (e.key === 'Enter') unlockVault(); });
        $('btn-lock-vault-profiles').addEventListener('click', lockVaultLocal);
        $('btn-open-change-pw').addEventListener('click', () => {
            $('current-master-pw').value = '';
            $('new-master-pw').value = '';
            $('confirm-master-pw').value = '';
            $('pw-strength-fill').style.width = '0%';
            openModal('modal-change-password');
        });
        $('new-master-pw').addEventListener('input', (e) => evaluatePasswordStrength(e.target.value));
        $('btn-submit-change-pw').addEventListener('click', submitChangeMasterPassword);
        $('btn-export-vault').addEventListener('click', exportVaultBackup);
        $('btn-import-vault').addEventListener('click', () => openModal('modal-import-vault'));
        $('btn-submit-import-vault').addEventListener('click', submitImportVault);

        // Add / Edit server form
        $('btn-add-server').addEventListener('click', showNewProfileForm);
        $('login-mode').addEventListener('change', updateProtocolFormFields);
        $('login-cancel-btn').addEventListener('click', () => {
            editingProfileIndex = null;
            editingResetHostKey = false;
            renderProfiles();
        });
        $('save-only-btn').addEventListener('click', saveProfileOnly);
        $('login-btn').addEventListener('click', saveAndLogin);
        $('password').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveAndLogin(); });
        $('btn-reset-hostkey').addEventListener('click', () => {
            editingResetHostKey = true;
            $('pinned-hostkey-box').classList.add('hidden');
            Toast.show('Pinned host key will be reset on save/connect.', 'warning');
        });
        $('btn-trust-new-hostkey').addEventListener('click', async () => {
            closeModals();
            if (!pendingHostKeyRetry) return;
            const { payload, targetProfileIdx, newFingerprint } = pendingHostKeyRetry;
            pendingHostKeyRetry = null;
            await performLogin({ ...payload, trustedHostKey: newFingerprint }, targetProfileIdx);
        });

        // Header actions
        $('btn-refresh-dir').addEventListener('click', () => loadFiles(currentDir, true));
        $('btn-lock-vault-dash').addEventListener('click', () => logout(true));
        $('btn-logout').addEventListener('click', () => logout(false));

        // Explorer toolbar & bookmarks
        $('btn-toggle-bookmark').addEventListener('click', toggleCurrentBookmark);
        $('btn-back-up').addEventListener('click', navigateUp);
        $('btn-new-file').addEventListener('click', () => openCreateModal('file'));
        $('btn-new-folder').addEventListener('click', () => openCreateModal('folder'));

        // Type filter chips, dotfiles toggle & view mode
        document.querySelectorAll('[data-type-filter]').forEach(chip => {
            chip.addEventListener('click', () => {
                typeFilter = chip.dataset.typeFilter;
                document.querySelectorAll('[data-type-filter]').forEach(c => c.classList.toggle('active', c === chip));
                applyFilterAndSort();
            });
        });
        $('btn-toggle-hidden').addEventListener('click', () => {
            showHidden = !showHidden;
            localStorage.setItem('ftp_show_hidden', String(showHidden));
            applyFilterAndSort();
        });
        $('btn-view-list').addEventListener('click', () => setViewMode('list'));
        $('btn-view-grid').addEventListener('click', () => setViewMode('grid'));
        $('btn-view-list').classList.toggle('active', viewMode === 'list');
        $('btn-view-grid').classList.toggle('active', viewMode === 'grid');

        const debouncedFilter = debounce(applyFilterAndSort, 120);
        $('filter-input').addEventListener('input', () => {
            if (isSearchMode) return;
            debouncedFilter();
        });
        $('filter-input').addEventListener('keydown', (e) => {
            if (e.key === 'Enter') runDeepSearch();
        });
        $('filter-clear').addEventListener('click', () => {
            $('filter-input').value = '';
            if (isSearchMode) exitDeepSearch(true);
            else applyFilterAndSort();
        });
        $('btn-deep-search').addEventListener('click', runDeepSearch);
        $('btn-exit-search').addEventListener('click', () => exitDeepSearch(true));

        // Sorting columns
        document.querySelectorAll('.sortable-th').forEach(th => {
            th.addEventListener('click', () => {
                const field = th.dataset.sort;
                if (sortState.field === field) {
                    sortState.dir = sortState.dir === 'asc' ? 'desc' : 'asc';
                } else {
                    sortState = { field, dir: field === 'name' ? 'asc' : 'desc' };
                }
                applyFilterAndSort();
            });
        });

        // Uploads & conflict mode persistence
        const savedConflict = localStorage.getItem('ftp_conflict_mode');
        if (savedConflict && ['overwrite', 'rename', 'skip'].includes(savedConflict)) {
            $('conflict-mode').value = savedConflict;
        }
        $('conflict-mode').addEventListener('change', (e) => {
            localStorage.setItem('ftp_conflict_mode', e.target.value);
        });

        const dropZone = $('drop-zone');
        dropZone.addEventListener('click', () => $('file-input').click());
        dropZone.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('dragover'); });
        dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.classList.remove('dragover');
            uploadFiles(e.dataTransfer.files, false);
        });
        $('file-input').addEventListener('change', (e) => {
            uploadFiles(e.target.files, false);
            e.target.value = '';
        });
        $('btn-upload-folder').addEventListener('click', () => $('folder-input').click());
        $('folder-input').addEventListener('change', (e) => {
            uploadFiles(e.target.files, true);
            e.target.value = '';
        });

        // Bulk selection bar
        $('select-all-cb').addEventListener('change', (e) => toggleSelectAll(e.target.checked));
        $('btn-bulk-download').addEventListener('click', bulkDownload);
        $('btn-bulk-zip').addEventListener('click', openBulkZipModal);
        $('btn-bulk-rename').addEventListener('click', openBatchRenameModal);
        $('btn-bulk-copy').addEventListener('click', () => copyToClipboard(getSelectedPaths(), 'copy'));
        $('btn-bulk-move').addEventListener('click', () => copyToClipboard(getSelectedPaths(), 'move'));
        $('btn-bulk-delete').addEventListener('click', bulkDelete);
        $('btn-bulk-clear').addEventListener('click', () => {
            $('select-all-cb').checked = false;
            toggleSelectAll(false);
        });

        // Batch rename inputs
        ['batch-find', 'batch-replace', 'batch-prefix', 'batch-suffix'].forEach(id => {
            $(id).addEventListener('input', renderBatchRenamePreview);
        });
        $('btn-submit-batch-rename').addEventListener('click', submitBatchRename);

        // Clipboard bar
        $('btn-clipboard-paste').addEventListener('click', () => executePaste());
        $('btn-clipboard-browse').addEventListener('click', openFolderPickerModal);
        $('btn-clipboard-cancel').addEventListener('click', clearClipboard);
        $('btn-clipboard-close-mobile').addEventListener('click', clearClipboard);

        // Folder picker modal
        $('btn-picker-mkdir').addEventListener('click', createSubfolderInPicker);
        $('picker-paste-btn').addEventListener('click', () => {
            closeModals();
            executePaste(pickerSelectedDir);
        });

        // Other modals
        $('btn-submit-rename').addEventListener('click', submitRename);
        $('rename-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitRename(); });
        $('btn-submit-create').addEventListener('click', submitCreate);
        $('create-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitCreate(); });
        $('btn-submit-zip').addEventListener('click', submitZip);
        $('zip-name-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitZip(); });
        $('btn-submit-chmod').addEventListener('click', submitChmod);
        $('chmod-octal-input').addEventListener('input', (e) => syncChmodCheckboxesFromOctal(e.target.value));
        $('chmod-octal-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitChmod(); });
        document.querySelectorAll('.chmod-cb').forEach(cb => cb.addEventListener('change', syncOctalFromChmodCheckboxes));

        $('btn-copy-prop-path').addEventListener('click', async () => {
            if (!activePropItem) return;
            await copyTextToClipboard(`/${activePropItem.path}`);
            Toast.show('Remote path copied to clipboard.', 'success');
        });

        // Mobile action sheet
        $('mobile-action-sheet').addEventListener('click', (e) => {
            if (e.target === $('mobile-action-sheet')) closeMobileActionSheet();
        });
        $('btn-close-sheet').addEventListener('click', closeMobileActionSheet);

        // Editor toolbar actions
        $('btn-editor-back').addEventListener('click', returnToExplorer);
        $('btn-editor-tools').addEventListener('click', () => $('editor-tools-menu').classList.toggle('hidden'));
        document.querySelectorAll('[data-editor-action]').forEach(btn => {
            btn.addEventListener('click', () => {
                const action = btn.dataset.editorAction;
                $('editor-tools-menu').classList.add('hidden');
                if (action === 'undo') editorUndo();
                else if (action === 'redo') editorRedo();
                else if (action === 'font-down') adjustFontSize(-1);
                else if (action === 'font-up') adjustFontSize(1);
                else if (action === 'wrap') toggleWordWrap();
                else if (action === 'tabsize') toggleTabSize();
                else if (action === 'goto') promptGotoLine();
                else if (action === 'copy-all') {
                    const tab = getActiveTab();
                    if (tab) {
                        copyTextToClipboard(tab.session.getValue()).then(() => Toast.show('File content copied.', 'success'));
                    }
                }
                else if (action === 'download') {
                    const tab = getActiveTab();
                    if (tab) downloadSingle(tab.path);
                }
                else if (action === 'find' && aceInstance) aceInstance.execCommand('find');
                else if (action === 'tab' && aceInstance) { aceInstance.indent(); aceInstance.focus(); }
                else if (action === 'select-all' && aceInstance) { aceInstance.selectAll(); aceInstance.focus(); }
                else if (action === 'save') saveCode(false);
                else if (action === 'save-exit') saveCode(true);
                else if (action === 'close-all') returnToExplorer();
            });
        });

        // Media viewer controls
        $('btn-media-prev').addEventListener('click', () => stepMedia(-1));
        $('btn-media-next').addEventListener('click', () => stepMedia(1));
        $('btn-media-download').addEventListener('click', () => {
            if (mediaList[mediaIndex]) downloadSingle(mediaList[mediaIndex]);
        });
        $('btn-close-media').addEventListener('click', returnToExplorer);

        // Task panel
        $('btn-clear-tasks').addEventListener('click', () => {
            $('task-panel-body').textContent = '';
            $('task-panel').style.display = 'none';
        });
        $('btn-hide-tasks').addEventListener('click', () => {
            $('task-panel').style.display = 'none';
        });

        // Global dismiss handlers
        document.addEventListener('click', (e) => {
            if (!e.target.closest('.theme-dropdown-container')) {
                $('theme-menu').classList.add('hidden');
                $('auth-theme-menu').classList.add('hidden');
            }
            if (!e.target.closest('.editor-tools-wrapper')) {
                $('editor-tools-menu').classList.add('hidden');
            }
            if (!e.target.closest('.context-menu')) {
                hideContextMenu();
            }
        });
        document.addEventListener('scroll', hideContextMenu, true);

        // System theme change
        window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
            if (currentTheme === 'auto') applyTheme('auto');
        });

        // Mobile soft keyboard viewport resize for Ace
        if (window.visualViewport) {
            window.visualViewport.addEventListener('resize', () => {
                if (aceInstance && !$('editor-view').classList.contains('hidden')) {
                    aceInstance.resize();
                    try { aceInstance.renderer.scrollCursorIntoView(); } catch { }
                }
            });
        }

        // Warn before closing tab with unsaved editor changes
        window.addEventListener('beforeunload', (e) => {
            if (editorTabs.some(t => t.isDirty)) {
                e.preventDefault();
                e.returnValue = '';
            }
        });

        // Global keyboard shortcuts (Explorer only when not typing)
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                hideContextMenu();
                closeModals();
                closeMobileActionSheet();
                return;
            }

            const inDashboard = !$('dashboard-view').classList.contains('hidden');
            const inMedia = !$('media-view').classList.contains('hidden');
            const inExplorer = !$('explorer-view').classList.contains('hidden');
            const anyModalOpen = Array.from(document.querySelectorAll('.modal-overlay')).some(m => m.classList.contains('active'));
            const tag = (document.activeElement && document.activeElement.tagName) || '';
            const isTyping = ['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) || (document.activeElement && document.activeElement.isContentEditable);

            if (inDashboard && inMedia && !anyModalOpen && !isTyping) {
                if (e.key === 'ArrowLeft') { e.preventDefault(); stepMedia(-1); }
                else if (e.key === 'ArrowRight') { e.preventDefault(); stepMedia(1); }
                return;
            }
            if (!inDashboard || !inExplorer || anyModalOpen || isTyping) return;

            if (e.key === '/') {
                e.preventDefault();
                $('filter-input').focus();
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a') {
                e.preventDefault();
                $('select-all-cb').checked = true;
                toggleSelectAll(true);
            } else if (e.key === 'F2') {
                const selected = getSelectedPaths();
                if (selected.length === 1) {
                    const item = visibleFiles.find(f => f.path === selected[0]);
                    if (item) openSingleRename(item.path, item.name);
                }
            } else if (e.key === 'Delete') {
                const selected = getSelectedPaths();
                if (selected.length === 1) singleDelete(selected[0]);
                else if (selected.length > 1) bulkDelete();
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') {
                const selected = getSelectedPaths();
                if (selected.length) {
                    e.preventDefault();
                    copyToClipboard(selected, 'copy');
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'x') {
                const selected = getSelectedPaths();
                if (selected.length) {
                    e.preventDefault();
                    copyToClipboard(selected, 'move');
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') {
                if (appClipboard && appClipboard.paths.length) {
                    e.preventDefault();
                    executePaste();
                }
            } else if ((e.altKey && e.key === 'ArrowUp') || e.key === 'Backspace') {
                e.preventDefault();
                navigateUp();
            }
        });
    }

    // ==========================================
    // BOOTSTRAP
    // ==========================================
    async function init() {
        applyTheme(currentTheme);
        bindEvents();
        updateVaultPromptText();

        try {
            const res = await fetch('/api/session-status');
            const status = await res.json();
            if (status && status.authenticated) {
                const display = status.label ? `${status.label} (${status.host})` : `${status.username}@${status.host}`;
                const tag = (status.exactMode || status.mode || 'FTP').toUpperCase();
                activeServerKey = `${status.username}@${status.host}:${status.port || (status.mode === 'sftp' ? 22 : 21)}`;
                showDashboard(`${display} (${tag})`);
                startSessionTimers(status.remainingMs, status.maxIdleMs);
                await loadFiles(status.defaultDir || '', true);
                Toast.show(`Connected to ${status.host}`, 'success');
                return;
            }
        } catch { }
    }

    init();
})();
