// AzzuPass Password Manager - Client-Side AES-256-GCM Encrypted Vault

const PASSPHRASE_WORDS = [
    'anchor', 'apricot', 'arctic', 'arrow', 'atlas', 'aurora', 'autumn', 'bamboo',
    'beacon', 'breeze', 'bridge', 'bronze', 'canyon', 'cedar', 'cipher', 'citadel',
    'cloud', 'cobalt', 'comet', 'compass', 'coral', 'cosmos', 'crimson', 'crystal',
    'cypress', 'dawn', 'delta', 'desert', 'diamond', 'dolphin', 'dragon', 'drift',
    'eagle', 'echo', 'eclipse', 'emerald', 'ember', 'falcon', 'fjord', 'flame',
    'forest', 'fortress', 'fossil', 'frost', 'galaxy', 'garden', 'garnet', 'glacier',
    'granite', 'harbor', 'harvest', 'haven', 'hawk', 'horizon', 'island', 'ivory',
    'jasper', 'juniper', 'kestrel', 'lagoon', 'lantern', 'laurel', 'legend', 'lemon',
    'lotus', 'lunar', 'magnet', 'maple', 'marble', 'meadow', 'meteor', 'mirage',
    'monarch', 'monsoon', 'mosaic', 'mountain', 'nebula', 'nectar', 'nimbus', 'north',
    'oak', 'oasis', 'obsidian', 'ocean', 'olive', 'omega', 'onyx', 'opal',
    'oracle', 'orbit', 'orchid', 'osprey', 'otter', 'oxygen', 'palace', 'panther',
    'paradox', 'pebble', 'pelican', 'pendulum', 'pepper', 'phoenix', 'photon', 'pine',
    'pioneer', 'planet', 'platinum', 'plaza', 'polar', 'prairie', 'prism', 'pulse',
    'python', 'quartz', 'quest', 'quiver', 'radiant', 'raindrop', 'ranger', 'raven',
    'redwood', 'reef', 'relic', 'ridge', 'ripple', 'river', 'rocket', 'ruby',
    'saffron', 'sage', 'sapphire', 'saturn', 'scarlet', 'scepter', 'sector', 'sequoia',
    'shadow', 'shelter', 'shield', 'sierra', 'signal', 'silver', 'skyline', 'solstice',
    'sonnet', 'spark', 'spectrum', 'sphere', 'spruce', 'starlight', 'storm', 'summit',
    'sunbeam', 'sunrise', 'thunder', 'timber', 'titanium', 'topaz', 'tornado', 'torrent',
    'tracker', 'treasure', 'trident', 'tundra', 'turf', 'twilight', 'typhoon', 'umbra',
    'unicorn', 'valley', 'vanguard', 'velvet', 'venture', 'vertex', 'vessel', 'vibrant',
    'victor', 'violet', 'vision', 'volcano', 'vortex', 'voyager', 'walnut', 'warden',
    'whisper', 'wildfire', 'willow', 'winter', 'wizard', 'wonder', 'zenith', 'zephyr'
];

const COMMON_WEAK_PASSWORDS = new Set([
    '123456', '12345678', '123456789', '1234567890', 'password', 'password1',
    'password123', 'qwerty', 'qwerty123', 'abc123', 'letmein', 'welcome',
    'admin', 'admin123', 'iloveyou', '111111', '000000', 'passw0rd',
    'monkey', 'dragon', 'sunshine', 'princess', 'football', 'baseball',
    'master', 'shadow', 'ashley', 'superman', 'michael', 'charlie',
    'trustno1', 'demo123', 'test1234', 'changeme', 'p@ssword', 'p@ssw0rd'
]);

class CryptoVault {
    static isSupported() {
        return typeof window !== 'undefined' &&
            window.crypto &&
            typeof window.crypto.getRandomValues === 'function' &&
            window.crypto.subtle;
    }

    static getRandomBytes(length) {
        const bytes = new Uint8Array(length);
        window.crypto.getRandomValues(bytes);
        return bytes;
    }

    static randomInt(max) {
        if (max <= 0) return 0;
        const range = 0x100000000;
        const limit = range - (range % max);
        const buf = new Uint32Array(1);
        let value;
        do {
            window.crypto.getRandomValues(buf);
            value = buf[0];
        } while (value >= limit);
        return value % max;
    }

    static bytesToBase64(bytes) {
        let binary = '';
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        return btoa(binary);
    }

    static base64ToBytes(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    static async deriveAuthHash(password, saltBytes = null, iterations = 210000) {
        if (!this.isSupported()) {
            throw new Error('Web Crypto API is unavailable in this browser context.');
        }
        const salt = saltBytes || this.getRandomBytes(16);
        const enc = new TextEncoder();
        const keyMaterial = await window.crypto.subtle.importKey(
            'raw',
            enc.encode(password),
            'PBKDF2',
            false,
            ['deriveBits']
        );
        const bits = await window.crypto.subtle.deriveBits(
            {
                name: 'PBKDF2',
                salt,
                iterations,
                hash: 'SHA-256'
            },
            keyMaterial,
            256
        );
        return {
            v: 2,
            kdf: 'PBKDF2-SHA256',
            iterations,
            salt: this.bytesToBase64(salt),
            hash: this.bytesToBase64(new Uint8Array(bits))
        };
    }

    static async verifyAuthHash(password, storedAuth) {
        if (!storedAuth || typeof storedAuth !== 'object') return false;
        const salt = this.base64ToBytes(storedAuth.salt);
        const derived = await this.deriveAuthHash(password, salt, storedAuth.iterations || 210000);
        return this.constantTimeEqual(derived.hash, storedAuth.hash);
    }

    static constantTimeEqual(a, b) {
        if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
            return false;
        }
        let diff = 0;
        for (let i = 0; i < a.length; i++) {
            diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
        }
        return diff === 0;
    }

    static async deriveAesKey(password, salt, iterations = 210000) {
        if (!this.isSupported()) {
            throw new Error('Web Crypto API is unavailable in this browser context.');
        }
        const enc = new TextEncoder();
        const keyMaterial = await window.crypto.subtle.importKey(
            'raw',
            enc.encode(password),
            'PBKDF2',
            false,
            ['deriveKey']
        );
        return window.crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt,
                iterations,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    static async encrypt(plaintext, password) {
        const salt = this.getRandomBytes(16);
        const iv = this.getRandomBytes(12);
        const iterations = 210000;
        const aesKey = await this.deriveAesKey(password, salt, iterations);
        const enc = new TextEncoder();
        const cipherBuffer = await window.crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            aesKey,
            enc.encode(plaintext)
        );
        return JSON.stringify({
            v: 2,
            alg: 'AES-GCM',
            kdf: 'PBKDF2-SHA256',
            iterations,
            salt: this.bytesToBase64(salt),
            iv: this.bytesToBase64(iv),
            ct: this.bytesToBase64(new Uint8Array(cipherBuffer))
        });
    }

    static async decrypt(payloadStr, password) {
        try {
            const parsed = JSON.parse(payloadStr);
            if (parsed && parsed.v === 2 && parsed.alg === 'AES-GCM') {
                const salt = this.base64ToBytes(parsed.salt);
                const iv = this.base64ToBytes(parsed.iv);
                const ct = this.base64ToBytes(parsed.ct);
                const aesKey = await this.deriveAesKey(password, salt, parsed.iterations || 210000);
                const plainBuffer = await window.crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv },
                    aesKey,
                    ct
                );
                return {
                    data: new TextDecoder().decode(plainBuffer),
                    needsMigration: false
                };
            }
        } catch (err) {
            if (payloadStr && payloadStr.trim().startsWith('{')) {
                throw err;
            }
        }

        // Legacy XOR + base64 decryption fallback for seamless migration
        const raw = atob(payloadStr);
        let result = '';
        for (let i = 0; i < raw.length; i++) {
            result += String.fromCharCode(raw.charCodeAt(i) ^ password.charCodeAt(i % password.length));
        }
        return {
            data: result,
            needsMigration: true
        };
    }

    static async sha1Hex(text) {
        const buffer = new TextEncoder().encode(text);
        const digest = await window.crypto.subtle.digest('SHA-1', buffer);
        return Array.from(new Uint8Array(digest))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('')
            .toUpperCase();
    }
}

class SecurePass {
    constructor() {
        this.state = {
            isLoggedIn: false,
            currentUser: null,
            masterKey: null,
            passwords: [],
            cards: [],
            notes: [],
            trash: [],
            auditLog: [],
            settings: {},
            vaultLocked: true,
            autoLockTimer: null,
            clipboardTimer: null,
            lastCopiedValue: null,
            totpViewTimer: null,
            authHubTimer: null,
            currentPage: 'dashboard',
            activeFilter: 'all',
            activeCategory: 'all',
            sortBy: 'newest',
            searchQuery: '',
            walletTab: 'cards',
            walletSearch: '',
            authSearch: '',
            generatorMode: 'random',
            currentGeneratedPassword: '',
            generatedHistory: [],
            breachedIds: new Set(),
            selectMode: false,
            selectedIds: new Set(),
            viewMode: 'grid'
        };

        this.saveQueue = Promise.resolve();
        this.saveDebounceTimer = null;
        this.notificationTimer = null;
        this.mediaQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

        this.init();
    }

    async init() {
        if (!CryptoVault.isSupported()) {
            this.showNotification('Web Crypto API requires HTTPS, localhost, or file://.', 'error');
        }

        this.setupEventListeners();
        await this.initDemoData();
        this.checkLoginStatus();
        this.generatePassword(false);
        this.updatePasswordStrength();

        const loading = document.getElementById('loading-screen');
        if (loading) {
            loading.style.opacity = '0';
            setTimeout(() => {
                loading.style.display = 'none';
            }, 350);
        }
    }

    // ---------- Security & Utilities ----------

    escapeHTML(value) {
        if (value === null || value === undefined) return '';
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    sanitizeUrl(rawUrl) {
        if (!rawUrl || typeof rawUrl !== 'string') return '';
        const trimmed = rawUrl.trim();
        if (!trimmed) return '';
        try {
            const parsed = new URL(trimmed);
            if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
                return parsed.href;
            }
            return '';
        } catch (e) {
            return '';
        }
    }

    parseAndValidateFormUrl(rawUrl) {
        const trimmed = String(rawUrl || '').trim();
        if (!trimmed) return { valid: true, url: '' };
        const candidate = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
        const safe = this.sanitizeUrl(candidate);
        if (!safe) return { valid: false, url: '' };
        return { valid: true, url: safe };
    }

    getInitials(name) {
        const parts = String(name || 'U').trim().split(/\s+/).filter(Boolean);
        if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
        return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    }

    getAvatarHue(seed) {
        const str = String(seed || 'AzzuPass');
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            hash = str.charCodeAt(i) + ((hash << 5) - hash);
        }
        return Math.abs(hash) % 360;
    }

    legacyHashPassword(password) {
        let hash = 0;
        for (let i = 0; i < password.length; i++) {
            const char = password.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash;
        }
        return hash.toString();
    }

    async verifyUserMasterPassword(password, userData) {
        if (userData.auth && userData.auth.v === 2) {
            return CryptoVault.verifyAuthHash(password, userData.auth);
        }
        if (userData.passwordHash) {
            return userData.passwordHash === this.legacyHashPassword(password);
        }
        return false;
    }

    // ---------- Custom In-App Dialogs ----------

    showConfirmModal({ title = 'Confirm Action', message = '', confirmText = 'Confirm', cancelText = 'Cancel', danger = false } = {}) {
        return new Promise((resolve) => {
            const modal = document.createElement('div');
            modal.className = 'modal dynamic-modal active';
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.innerHTML = `
                <div class="modal-content" style="max-width: 440px;">
                    <div class="modal-header">
                        <h2>${this.escapeHTML(title)}</h2>
                        <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                    </div>
                    <div class="modal-body">
                        <p style="color: var(--light-gray); font-size: 14px; line-height: 1.6;">${this.escapeHTML(message)}</p>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-secondary close-modal">${this.escapeHTML(cancelText)}</button>
                        <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="dialog-confirm-btn">${this.escapeHTML(confirmText)}</button>
                    </div>
                </div>
            `;
            document.body.appendChild(modal);

            let settled = false;
            const finish = (result) => {
                if (settled) return;
                settled = true;
                document.removeEventListener('keydown', onKey);
                modal.remove();
                resolve(result);
            };

            const onKey = (e) => {
                if (e.key === 'Escape') finish(false);
                else if (e.key === 'Enter') {
                    e.preventDefault();
                    finish(true);
                }
            };
            document.addEventListener('keydown', onKey);

            modal.querySelector('#dialog-confirm-btn').addEventListener('click', () => finish(true));
            modal.querySelectorAll('.close-modal').forEach(btn => {
                btn.addEventListener('click', () => finish(false));
            });
            modal.addEventListener('click', (e) => {
                if (e.target === modal) finish(false);
            });

            modal.querySelector('#dialog-confirm-btn').focus();
        });
    }

    showPromptModal({ title = 'Enter Password', message = '', placeholder = 'Master password', confirmText = 'Unlock & Import' } = {}) {
        return new Promise((resolve) => {
            const modal = document.createElement('div');
            modal.className = 'modal dynamic-modal active';
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.innerHTML = `
                <div class="modal-content" style="max-width: 440px;">
                    <div class="modal-header">
                        <h2>${this.escapeHTML(title)}</h2>
                        <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                    </div>
                    <div class="modal-body">
                        <p style="color: var(--gray); font-size: 13.5px; margin-bottom: 14px;">${this.escapeHTML(message)}</p>
                        <div class="form-group" style="margin-bottom: 0;">
                            <label for="dialog-prompt-input">Master Password</label>
                            <input type="password" id="dialog-prompt-input" placeholder="${this.escapeHTML(placeholder)}" autocomplete="off">
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-secondary close-modal">Cancel</button>
                        <button type="button" class="btn btn-primary" id="dialog-prompt-submit">${this.escapeHTML(confirmText)}</button>
                    </div>
                </div>
            `;
            document.body.appendChild(modal);

            const input = modal.querySelector('#dialog-prompt-input');
            let settled = false;
            const finish = (val) => {
                if (settled) return;
                settled = true;
                document.removeEventListener('keydown', onKey);
                modal.remove();
                resolve(val);
            };

            const onKey = (e) => {
                if (e.key === 'Escape') finish(null);
            };
            document.addEventListener('keydown', onKey);

            input.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    finish(input.value);
                }
            });

            modal.querySelector('#dialog-prompt-submit').addEventListener('click', () => finish(input.value));
            modal.querySelectorAll('.close-modal').forEach(btn => {
                btn.addEventListener('click', () => finish(null));
            });
            modal.addEventListener('click', (e) => {
                if (e.target === modal) finish(null);
            });

            input.focus();
        });
    }

    // ---------- Initialization & Auth Screens ----------

    checkLoginStatus() {
        const userDataStr = localStorage.getItem('securepass_user');
        const encryptedData = localStorage.getItem('securepass_vault');

        if (userDataStr && encryptedData) {
            this.showLoginScreen();
            this.updateDemoHint();
        } else {
            this.showRegisterScreen();
        }
    }

    updateDemoHint() {
        const demoHint = document.getElementById('demo-hint');
        if (!demoHint) return;
        try {
            const user = JSON.parse(localStorage.getItem('securepass_user') || 'null');
            if (user && user.email === 'demo@example.com' && user.isDemo) {
                demoHint.style.display = 'flex';
            } else {
                demoHint.style.display = 'none';
            }
        } catch (e) {
            demoHint.style.display = 'none';
        }
    }

    setupEventListeners() {
        // Auth navigation
        const showRegisterBtn = document.getElementById('show-register');
        const showLoginBtn = document.getElementById('show-login');
        const loginForm = document.getElementById('login-form');
        const registerForm = document.getElementById('register-form');
        const unlockForm = document.getElementById('unlock-form');
        const fillDemoBtn = document.getElementById('fill-demo-btn');

        if (showRegisterBtn) {
            showRegisterBtn.addEventListener('click', (e) => {
                e.preventDefault();
                this.showRegisterScreen();
            });
        }

        if (showLoginBtn) {
            showLoginBtn.addEventListener('click', (e) => {
                e.preventDefault();
                this.showLoginScreen();
            });
        }

        if (fillDemoBtn) {
            fillDemoBtn.addEventListener('click', () => {
                document.getElementById('login-email').value = 'demo@example.com';
                document.getElementById('login-password').value = 'demo123';
                this.handleLogin();
            });
        }

        if (loginForm) {
            loginForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.handleLogin();
            });
        }

        if (registerForm) {
            registerForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.handleRegister();
            });
        }

        if (unlockForm) {
            unlockForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.handleUnlock();
            });
        }

        // Caps Lock warning on login password
        const loginPassInput = document.getElementById('login-password');
        if (loginPassInput) {
            const capsWarning = loginPassInput.closest('.form-group')?.querySelector('.caps-warning');
            const updateCaps = (e) => {
                if (!capsWarning || typeof e.getModifierState !== 'function') return;
                capsWarning.style.display = e.getModifierState('CapsLock') ? 'flex' : 'none';
            };
            loginPassInput.addEventListener('keydown', updateCaps);
            loginPassInput.addEventListener('keyup', updateCaps);
            loginPassInput.addEventListener('blur', () => {
                if (capsWarning) capsWarning.style.display = 'none';
            });
        }

        const switchAccountBtn = document.getElementById('switch-account-btn');
        if (switchAccountBtn) {
            switchAccountBtn.addEventListener('click', (e) => {
                e.preventDefault();
                this.hideLockScreen();
                this.handleLogout();
            });
        }

        // Password visibility toggles
        this.bindVisibilityToggle('toggle-login-password', 'login-password');
        this.bindVisibilityToggle('toggle-register-password', 'register-password');
        this.bindVisibilityToggle('toggle-register-confirm', 'register-confirm');
        this.bindVisibilityToggle('toggle-unlock-password', 'unlock-password');
        this.bindVisibilityToggle('toggle-password-visibility', 'password-value');
        this.bindVisibilityToggle('toggle-edit-password', 'edit-password-value');

        // Strength meters (Register + Add Modal + Edit Modal)
        const registerPasswordInput = document.getElementById('register-password');
        if (registerPasswordInput) {
            registerPasswordInput.addEventListener('input', (e) => {
                this.checkPasswordStrength(e.target.value, 'strength-fill', 'strength-label');
            });
        }

        const addPassInput = document.getElementById('password-value');
        if (addPassInput) {
            addPassInput.addEventListener('input', (e) => {
                this.checkPasswordStrength(e.target.value, 'add-strength-fill', 'add-strength-label');
            });
        }

        const editPassInput = document.getElementById('edit-password-value');
        if (editPassInput) {
            editPassInput.addEventListener('input', (e) => {
                this.checkPasswordStrength(e.target.value, 'edit-strength-fill', 'edit-strength-label');
            });
        }

        // Legal links
        const openTerms = document.getElementById('open-terms');
        const openPrivacy = document.getElementById('open-privacy');
        if (openTerms) {
            openTerms.addEventListener('click', (e) => {
                e.preventDefault();
                this.showLegalModal('terms');
            });
        }
        if (openPrivacy) {
            openPrivacy.addEventListener('click', (e) => {
                e.preventDefault();
                this.showLegalModal('privacy');
            });
        }

        // Mobile sidebar menu
        const mobileMenuBtn = document.getElementById('mobile-menu-btn');
        const closeMobileMenuBtn = document.getElementById('close-mobile-menu');
        const sidebarBackdrop = document.getElementById('sidebar-backdrop');
        if (mobileMenuBtn) mobileMenuBtn.addEventListener('click', () => this.toggleMobileSidebar());
        if (closeMobileMenuBtn) closeMobileMenuBtn.addEventListener('click', () => this.closeMobileSidebar());
        if (sidebarBackdrop) sidebarBackdrop.addEventListener('click', () => this.closeMobileSidebar());

        // Navigation
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const page = item.getAttribute('data-page');
                this.switchPage(page);
                this.closeMobileSidebar();
            });
        });

        // Dashboard clickable cards, View All, and Quick Actions
        document.querySelectorAll('.clickable-stat').forEach(card => {
            card.addEventListener('click', () => {
                const filter = card.getAttribute('data-filter') || 'all';
                this.switchPage('vault');
                this.filterPasswords(filter);
            });
        });

        const viewAllLink = document.getElementById('view-all-passwords');
        if (viewAllLink) {
            viewAllLink.addEventListener('click', (e) => {
                e.preventDefault();
                this.switchPage('vault');
                this.filterPasswords('all');
            });
        }

        const dashQuickGenerate = document.getElementById('dash-quick-generate');
        if (dashQuickGenerate) dashQuickGenerate.addEventListener('click', () => this.switchPage('generator'));

        const dashQuickScan = document.getElementById('dash-quick-scan');
        if (dashQuickScan) {
            dashQuickScan.addEventListener('click', () => {
                this.switchPage('security');
                this.runPasswordHealthCheck();
            });
        }

        const dashQuickExport = document.getElementById('dash-quick-export');
        if (dashQuickExport) dashQuickExport.addEventListener('click', () => this.openExportModal());

        // Add password buttons
        document.getElementById('add-password-btn').addEventListener('click', () => {
            this.showAddPasswordModal();
        });

        const addFirstBtn = document.getElementById('add-first-password');
        if (addFirstBtn) {
            addFirstBtn.addEventListener('click', () => {
                this.showAddPasswordModal();
            });
        }

        // Static modal close buttons & backdrop clicks
        document.querySelectorAll('.modal .close-modal').forEach(button => {
            button.addEventListener('click', () => {
                this.closeAllModals();
            });
        });

        document.querySelectorAll('.modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.closeAllModals();
                }
            });
        });

        // Add password form
        document.getElementById('save-password').addEventListener('click', () => {
            this.savePassword();
        });
        document.getElementById('password-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.savePassword();
        });
        document.getElementById('generate-for-form').addEventListener('click', () => {
            this.generatePasswordForForm('password-value', 'toggle-password-visibility', 'add-strength-fill', 'add-strength-label');
        });

        // Edit password modal listeners
        document.getElementById('update-password').addEventListener('click', () => {
            this.updatePassword();
        });
        document.getElementById('delete-password-btn').addEventListener('click', () => {
            this.deletePassword();
        });
        document.getElementById('edit-generate').addEventListener('click', () => {
            this.generatePasswordForForm('edit-password-value', 'toggle-edit-password', 'edit-strength-fill', 'edit-strength-label');
        });
        document.getElementById('edit-password-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.updatePassword();
        });

        // View modal action buttons
        document.getElementById('view-edit-btn').addEventListener('click', () => {
            const id = document.getElementById('view-password-modal').dataset.passwordId;
            this.closeAllModals();
            if (id) this.showEditPasswordModal(id);
        });
        document.getElementById('view-duplicate-btn').addEventListener('click', () => {
            const id = document.getElementById('view-password-modal').dataset.passwordId;
            this.closeAllModals();
            if (id) this.duplicatePasswordEntry(id);
        });
        document.getElementById('view-delete-btn').addEventListener('click', () => {
            const id = document.getElementById('view-password-modal').dataset.passwordId;
            if (id) this.deletePasswordById(id);
        });

        // Keyboard shortcuts modal button
        const shortcutsBtn = document.getElementById('shortcuts-btn');
        if (shortcutsBtn) {
            shortcutsBtn.addEventListener('click', () => {
                document.getElementById('shortcuts-modal').classList.add('active');
            });
        }

        // 2FA Authenticator Hub listeners
        const authSearch = document.getElementById('auth-search');
        if (authSearch) {
            authSearch.addEventListener('input', (e) => {
                this.state.authSearch = e.target.value;
                this.renderAuthenticatorHub();
            });
        }
        const authAddBtn = document.getElementById('auth-add-entry-btn');
        if (authAddBtn) {
            authAddBtn.addEventListener('click', () => {
                this.showAddPasswordModal();
                setTimeout(() => document.getElementById('password-totp')?.focus(), 80);
            });
        }

        // Wallet (Payment Cards & Secure Notes) listeners
        document.querySelectorAll('[data-wallet-tab]').forEach(tab => {
            tab.addEventListener('click', () => {
                this.setWalletTab(tab.getAttribute('data-wallet-tab'));
            });
        });
        const walletSearch = document.getElementById('wallet-search');
        if (walletSearch) {
            walletSearch.addEventListener('input', (e) => {
                this.state.walletSearch = e.target.value;
                this.renderWallet();
            });
        }
        const addCardBtn = document.getElementById('add-card-btn');
        if (addCardBtn) addCardBtn.addEventListener('click', () => this.openCardModal());
        const saveCardBtn = document.getElementById('save-card-btn');
        if (saveCardBtn) saveCardBtn.addEventListener('click', () => this.saveCard());
        const cardForm = document.getElementById('card-form');
        if (cardForm) {
            cardForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.saveCard();
            });
        }
        const cardNumInput = document.getElementById('card-number');
        if (cardNumInput) {
            cardNumInput.addEventListener('input', (e) => {
                const digits = e.target.value.replace(/\D/g, '').slice(0, 19);
                e.target.value = digits.replace(/(\d{4})(?=\d)/g, '$1 ');
            });
        }

        const addNoteBtn = document.getElementById('add-note-btn');
        if (addNoteBtn) addNoteBtn.addEventListener('click', () => this.openNoteModal());
        const saveNoteBtn = document.getElementById('save-note-btn');
        if (saveNoteBtn) saveNoteBtn.addEventListener('click', () => this.saveNote());
        const noteForm = document.getElementById('note-form');
        if (noteForm) {
            noteForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.saveNote();
            });
        }

        // Trash & Audit Log actions
        const emptyTrashBtn = document.getElementById('empty-trash-btn');
        if (emptyTrashBtn) emptyTrashBtn.addEventListener('click', () => this.emptyTrash());
        const clearAuditBtn = document.getElementById('clear-audit-log');
        if (clearAuditBtn) {
            clearAuditBtn.addEventListener('click', async () => {
                this.state.auditLog = [];
                await this.saveVault();
                this.renderAuditLog();
                this.showNotification('Activity log cleared', 'info');
            });
        }

        // Password Generator
        document.querySelectorAll('[data-gen-mode]').forEach(btn => {
            btn.addEventListener('click', () => {
                this.setGeneratorMode(btn.getAttribute('data-gen-mode'));
            });
        });

        document.getElementById('generate-password').addEventListener('click', () => {
            this.generatePassword(true);
        });

        document.getElementById('copy-password').addEventListener('click', () => {
            const text = this.state.currentGeneratedPassword || document.getElementById('generated-password').textContent;
            if (text && !text.startsWith('Click Generate')) {
                this.copyToClipboard(text, true, document.getElementById('copy-password'));
            }
        });

        document.getElementById('save-generated-password').addEventListener('click', () => {
            const text = this.state.currentGeneratedPassword || document.getElementById('generated-password').textContent;
            this.showAddPasswordModal(text);
        });

        const clearGenHistoryBtn = document.getElementById('clear-gen-history');
        if (clearGenHistoryBtn) {
            clearGenHistoryBtn.addEventListener('click', () => {
                this.state.generatedHistory = [];
                this.renderGeneratorHistory();
            });
        }

        document.getElementById('length-slider').addEventListener('input', (e) => {
            document.getElementById('length-value').textContent = e.target.value;
            this.generatePassword(true);
        });

        document.querySelectorAll('#random-generator-settings input[type="checkbox"]').forEach(checkbox => {
            checkbox.addEventListener('change', () => {
                this.generatePassword(true);
            });
        });

        document.getElementById('word-count-slider').addEventListener('input', (e) => {
            document.getElementById('word-count-value').textContent = e.target.value;
            this.generatePassword(true);
        });

        document.getElementById('passphrase-separator').addEventListener('change', () => {
            this.generatePassword(true);
        });

        document.querySelectorAll('#passphrase-generator-settings input[type="checkbox"]').forEach(checkbox => {
            checkbox.addEventListener('change', () => {
                this.generatePassword(true);
            });
        });

        // Lock & Logout buttons
        document.getElementById('lock-vault-btn').addEventListener('click', () => {
            this.lockVault(false);
        });
        document.getElementById('logout-btn').addEventListener('click', () => {
            this.handleLogout();
        });

        // Quick Theme Toggle in Topbar
        const quickThemeBtn = document.getElementById('quick-theme-btn');
        if (quickThemeBtn) {
            quickThemeBtn.addEventListener('click', () => {
                const isLight = document.body.classList.contains('light-theme');
                const nextTheme = isLight ? 'dark' : 'light';
                const themeSelect = document.getElementById('theme-select');
                if (themeSelect) themeSelect.value = nextTheme;
                this.changeTheme(nextTheme);
            });
        }

        // Notification Center Popover
        const notificationBtn = document.getElementById('notification-btn');
        const notificationPanel = document.getElementById('notification-panel');
        if (notificationBtn && notificationPanel) {
            notificationBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                const isOpen = notificationPanel.classList.toggle('active');
                notificationPanel.setAttribute('aria-hidden', String(!isOpen));
            });

            document.addEventListener('click', (e) => {
                if (!notificationPanel.contains(e.target) && e.target !== notificationBtn) {
                    notificationPanel.classList.remove('active');
                    notificationPanel.setAttribute('aria-hidden', 'true');
                }
            });
        }

        // Settings controls
        document.getElementById('default-length').addEventListener('input', (e) => {
            const val = parseInt(e.target.value, 10);
            document.getElementById('default-length-value').textContent = val;
            this.state.settings.defaultLength = val;
            const genSlider = document.getElementById('length-slider');
            const genVal = document.getElementById('length-value');
            if (genSlider && genVal) {
                genSlider.value = val;
                genVal.textContent = val;
                this.generatePassword(false);
            }
            this.scheduleSaveVault();
        });

        document.getElementById('lock-timer').addEventListener('input', (e) => {
            const val = parseInt(e.target.value, 10);
            document.getElementById('lock-timer-value').textContent = val;
            this.state.settings.autoLockTime = val;
            this.updateSecurityStatus();
            this.scheduleSaveVault();
            if (this.state.isLoggedIn && !this.state.vaultLocked && this.state.settings.autoLock !== false) {
                this.startAutoLockTimer();
            }
        });

        ['clear-clipboard', 'autofill', 'breach-check', 'analytics'].forEach(settingId => {
            const el = document.getElementById(settingId);
            if (!el) return;
            el.addEventListener('change', (e) => {
                const keyMap = {
                    'clear-clipboard': 'clearClipboard',
                    'autofill': 'autofill',
                    'breach-check': 'breachCheck',
                    'analytics': 'analytics'
                };
                this.state.settings[keyMap[settingId]] = e.target.checked;
                this.saveVault();
                if (settingId === 'autofill') {
                    this.renderFilteredVault();
                }
                this.showNotification('Preference updated', 'success');
            });
        });

        // Export & Import & Delete
        document.getElementById('export-data').addEventListener('click', () => {
            this.openExportModal();
        });
        document.getElementById('export-encrypted-btn').addEventListener('click', () => {
            this.closeAllModals();
            this.exportEncryptedVault();
        });
        document.getElementById('export-json-btn').addEventListener('click', () => {
            this.closeAllModals();
            this.exportPlainJSON();
        });
        document.getElementById('export-csv-btn').addEventListener('click', () => {
            this.closeAllModals();
            this.exportCSV();
        });
        document.getElementById('import-data').addEventListener('click', () => {
            this.importVaultData();
        });
        document.getElementById('delete-account').addEventListener('click', () => {
            this.deleteAccount();
        });

        // Bulk select & delete controls
        document.getElementById('toggle-select-mode').addEventListener('click', () => {
            this.toggleSelectMode();
        });
        document.getElementById('cancel-select-mode').addEventListener('click', () => {
            this.exitSelectMode();
        });
        document.getElementById('delete-selected-btn').addEventListener('click', () => {
            this.deleteSelectedPasswords();
        });
        const selectAllVisibleBtn = document.getElementById('select-all-visible-btn');
        if (selectAllVisibleBtn) {
            selectAllVisibleBtn.addEventListener('click', () => {
                this.toggleSelectAllVisible();
            });
        }

        // Vault view switcher (Grid / List)
        document.querySelectorAll('[data-view-mode]').forEach(btn => {
            btn.addEventListener('click', () => {
                this.setVaultViewMode(btn.getAttribute('data-view-mode'));
            });
        });

        // Vault filter tabs, category, sort, search
        document.querySelectorAll('#vault-page .filter-tab').forEach(tab => {
            tab.addEventListener('click', () => {
                const filter = tab.getAttribute('data-filter');
                this.filterPasswords(filter);
            });
        });

        document.getElementById('vault-category-filter').addEventListener('change', (e) => {
            this.state.activeCategory = e.target.value;
            this.renderFilteredVault();
        });

        document.getElementById('vault-sort').addEventListener('change', (e) => {
            this.state.sortBy = e.target.value;
            this.renderFilteredVault();
        });

        document.getElementById('global-search').addEventListener('input', (e) => {
            this.handleSearchInput(e.target.value, true);
        });

        const clearGlobalSearchBtn = document.getElementById('clear-global-search');
        if (clearGlobalSearchBtn) {
            clearGlobalSearchBtn.addEventListener('click', () => {
                this.handleSearchInput('', false);
                document.getElementById('global-search').focus();
            });
        }

        document.getElementById('vault-search').addEventListener('input', (e) => {
            this.handleSearchInput(e.target.value, false);
        });

        // Recent passwords click -> View Details modal (unless clicking quick copy)
        document.getElementById('recent-passwords').addEventListener('click', (e) => {
            const copyBtn = e.target.closest('.recent-copy-btn');
            if (copyBtn) {
                e.stopPropagation();
                const pid = copyBtn.getAttribute('data-id');
                const entry = this.findPasswordById(pid);
                if (entry) this.copyToClipboard(entry.password, true, copyBtn);
                return;
            }
            const passwordItem = e.target.closest('.clickable-password');
            if (passwordItem) {
                const passwordId = passwordItem.getAttribute('data-id');
                if (passwordId) {
                    this.showPasswordDetails(passwordId);
                }
            }
        });

        // Activity listeners for Auto-Lock & Keyboard shortcuts
        document.addEventListener('click', () => this.resetAutoLock());
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.closeAllModals();
                if (notificationPanel) {
                    notificationPanel.classList.remove('active');
                    notificationPanel.setAttribute('aria-hidden', 'true');
                }
                this.closeMobileSidebar();
            }

            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                if (this.state.isLoggedIn && !this.state.vaultLocked) {
                    e.preventDefault();
                    const searchInput = document.getElementById('global-search');
                    if (searchInput) {
                        searchInput.focus();
                        searchInput.select();
                    }
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
                if (this.state.isLoggedIn && !this.state.vaultLocked) {
                    e.preventDefault();
                    this.lockVault(false);
                }
            } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'g') {
                if (this.state.isLoggedIn && !this.state.vaultLocked) {
                    e.preventDefault();
                    this.switchPage('generator');
                }
            } else if (e.altKey && e.key.toLowerCase() === 'n') {
                if (this.state.isLoggedIn && !this.state.vaultLocked) {
                    e.preventDefault();
                    this.showAddPasswordModal();
                }
            } else if (e.key === '?' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
                if (this.state.isLoggedIn && !this.state.vaultLocked) {
                    e.preventDefault();
                    document.getElementById('shortcuts-modal')?.classList.add('active');
                }
            }

            if (e.key.length === 1 || e.key === 'Enter' || e.key === 'Backspace' || e.key === 'Delete') {
                this.resetAutoLock();
            }
        });

        this.initTheme();
        this.initSecurityCenter();
    }

    bindVisibilityToggle(buttonId, inputId) {
        const btn = document.getElementById(buttonId);
        if (btn) {
            btn.addEventListener('click', () => {
                this.togglePasswordVisibility(inputId, buttonId);
            });
        }
    }

    resetVisibilityField(inputId, buttonId) {
        const input = document.getElementById(inputId);
        const btn = document.getElementById(buttonId);
        if (input) input.type = 'password';
        if (btn) {
            const icon = btn.querySelector('i');
            if (icon) {
                icon.classList.remove('fa-eye-slash');
                icon.classList.add('fa-eye');
            }
        }
    }

    toggleMobileSidebar() {
        const sidebar = document.getElementById('sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        if (!sidebar) return;
        const isOpen = sidebar.classList.toggle('mobile-open');
        if (backdrop) backdrop.classList.toggle('active', isOpen);
        document.body.classList.toggle('mobile-menu-open', isOpen);
    }

    closeMobileSidebar() {
        const sidebar = document.getElementById('sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        if (sidebar) sidebar.classList.remove('mobile-open');
        if (backdrop) backdrop.classList.remove('active');
        document.body.classList.remove('mobile-menu-open');
    }

    showAuthScreen() {
        document.getElementById('auth-screen').style.display = 'flex';
        document.getElementById('app-screen').style.display = 'none';
        document.getElementById('login-form').reset();
        document.getElementById('register-form').reset();
        this.resetVisibilityField('login-password', 'toggle-login-password');
        this.resetVisibilityField('register-password', 'toggle-register-password');
        this.resetVisibilityField('register-confirm', 'toggle-register-confirm');
        this.checkPasswordStrength('', 'strength-fill', 'strength-label');
    }

    showLoginScreen() {
        this.showAuthScreen();
        document.getElementById('login-container').style.display = 'block';
        document.getElementById('register-container').style.display = 'none';
        this.updateDemoHint();
    }

    showRegisterScreen() {
        this.showAuthScreen();
        document.getElementById('login-container').style.display = 'none';
        document.getElementById('register-container').style.display = 'block';
    }

    showAppScreen() {
        document.getElementById('auth-screen').style.display = 'none';
        document.getElementById('app-screen').style.display = 'block';
        this.loadPasswords();
        this.updateDashboard();
        this.updateSecurityStatus();
        this.updateNotifications();
    }

    togglePasswordVisibility(passwordFieldId, toggleButtonId) {
        const passwordField = document.getElementById(passwordFieldId);
        const toggleButton = document.getElementById(toggleButtonId);
        if (!passwordField || !toggleButton) return;
        const icon = toggleButton.querySelector('i');

        if (passwordField.type === 'password') {
            passwordField.type = 'text';
            if (icon) {
                icon.classList.remove('fa-eye');
                icon.classList.add('fa-eye-slash');
            }
        } else {
            passwordField.type = 'password';
            if (icon) {
                icon.classList.remove('fa-eye-slash');
                icon.classList.add('fa-eye');
            }
        }
    }

    checkPasswordStrength(password, fillId = 'strength-fill', labelId = 'strength-label') {
        const fill = document.getElementById(fillId);
        const label = document.getElementById(labelId);
        if (!fill || !label) return;

        if (!password) {
            fill.style.width = '0%';
            fill.className = 'strength-fill';
            label.textContent = 'Password strength';
            label.style.color = 'var(--gray)';
            return;
        }

        const analysis = this.analyzePasswordStrength(password);
        const percent = Math.max(10, Math.min(100, (analysis.score / 10) * 100));
        fill.style.width = `${percent}%`;

        if (analysis.level === 'weak') {
            fill.className = 'strength-fill weak';
            label.textContent = analysis.isCommon ? 'Weak (Common password)' : 'Weak';
            label.style.color = 'var(--danger)';
        } else if (analysis.level === 'medium') {
            fill.className = 'strength-fill medium';
            label.textContent = 'Medium';
            label.style.color = 'var(--warning)';
        } else {
            fill.className = 'strength-fill strong';
            label.textContent = 'Strong';
            label.style.color = 'var(--secondary)';
        }
    }

    // ---------- Registration, Login, Lock, Logout ----------

    async handleRegister() {
        const name = document.getElementById('register-name').value.trim();
        const email = document.getElementById('register-email').value.trim().toLowerCase();
        const password = document.getElementById('register-password').value;
        const confirm = document.getElementById('register-confirm').value;

        if (!name || !email) {
            this.showNotification('Please enter your name and email address', 'error');
            return;
        }

        if (password !== confirm) {
            this.showNotification('Passwords do not match', 'error');
            return;
        }

        if (password.length < 8) {
            this.showNotification('Master password must be at least 8 characters long', 'error');
            return;
        }

        const existingUser = localStorage.getItem('securepass_user');
        if (existingUser) {
            try {
                const parsed = JSON.parse(existingUser);
                if (!parsed.isDemo) {
                    const confirmed = await this.showConfirmModal({
                        title: 'Replace Existing Vault?',
                        message: 'An account already exists on this browser. Creating a new vault will permanently replace the existing one.',
                        confirmText: 'Replace Vault',
                        danger: true
                    });
                    if (!confirmed) return;
                }
            } catch (e) {
                // Proceed
            }
        }

        try {
            const auth = await CryptoVault.deriveAuthHash(password);
            const now = new Date().toISOString();

            const userData = {
                name,
                email,
                auth,
                isDemo: false,
                createdAt: now,
                lastPasswordChange: now
            };

            const vaultData = {
                passwords: [],
                cards: [],
                notes: [],
                trash: [],
                auditLog: [],
                settings: {
                    theme: localStorage.getItem('securepass_theme') || 'dark',
                    autoLock: true,
                    autoLockTime: 5,
                    breachAlerts: true,
                    defaultLength: 16,
                    clearClipboard: true,
                    autofill: true,
                    breachCheck: true,
                    analytics: false
                }
            };

            const encryptedVault = await CryptoVault.encrypt(JSON.stringify(vaultData), password);
            localStorage.setItem('securepass_user', JSON.stringify(userData));
            localStorage.setItem('securepass_vault', encryptedVault);
            localStorage.setItem('securepass_demo_initialized', 'true');
            localStorage.removeItem('securepass_last_health_check');

            this.showNotification('Vault created with AES-256 encryption! Please sign in.', 'success');
            setTimeout(() => {
                this.showLoginScreen();
                document.getElementById('login-email').value = email;
            }, 600);
        } catch (error) {
            console.error('Registration error:', error);
            this.showNotification('Failed to initialize encrypted vault', 'error');
        }
    }

    async handleLogin() {
        const email = document.getElementById('login-email').value.trim().toLowerCase();
        const password = document.getElementById('login-password').value;

        const userDataStr = localStorage.getItem('securepass_user');
        if (!userDataStr) {
            this.showNotification('No account found. Please register first.', 'error');
            return;
        }

        let userData;
        try {
            userData = JSON.parse(userDataStr);
        } catch (e) {
            this.showNotification('Corrupted user record', 'error');
            return;
        }

        if ((userData.email || '').toLowerCase() !== email) {
            this.showNotification('Invalid email or master password', 'error');
            return;
        }

        const isPasswordValid = await this.verifyUserMasterPassword(password, userData);
        if (!isPasswordValid) {
            this.showNotification('Invalid email or master password', 'error');
            return;
        }

        const encryptedVault = localStorage.getItem('securepass_vault');
        if (!encryptedVault) {
            this.showNotification('Vault data not found', 'error');
            return;
        }

        try {
            const decrypted = await CryptoVault.decrypt(encryptedVault, password);
            const vaultData = JSON.parse(decrypted.data);

            // Transparently upgrade legacy auth/XOR vault to PBKDF2 + AES-256-GCM
            const needsUpgrade = decrypted.needsMigration || !userData.auth;
            if (needsUpgrade) {
                userData.auth = await CryptoVault.deriveAuthHash(password);
                delete userData.passwordHash;
                localStorage.setItem('securepass_user', JSON.stringify(userData));
                const upgradedVault = await CryptoVault.encrypt(JSON.stringify(vaultData), password);
                localStorage.setItem('securepass_vault', upgradedVault);
            }

            if (vaultData.settings && vaultData.settings.twoFactorEnabled) {
                this.prompt2FAForLogin(vaultData, (verified, usedRecovery) => {
                    if (verified) {
                        this.completeLogin(userData, vaultData, password, usedRecovery);
                    }
                });
            } else {
                this.completeLogin(userData, vaultData, password, false);
            }
        } catch (error) {
            console.error('Decryption error:', error);
            this.showNotification('Failed to decrypt vault. Please check your password.', 'error');
        }
    }

    async handleUnlock() {
        const passwordInput = document.getElementById('unlock-password');
        const password = passwordInput.value;
        const userDataStr = localStorage.getItem('securepass_user');
        const encryptedVault = localStorage.getItem('securepass_vault');

        if (!userDataStr || !encryptedVault) {
            this.hideLockScreen();
            this.handleLogout();
            return;
        }

        try {
            const userData = JSON.parse(userDataStr);
            const isValid = await this.verifyUserMasterPassword(password, userData);
            if (!isValid) {
                this.showNotification('Incorrect master password', 'error');
                passwordInput.value = '';
                return;
            }

            const decrypted = await CryptoVault.decrypt(encryptedVault, password);
            const vaultData = JSON.parse(decrypted.data);

            const finishUnlock = (usedRecovery = false) => {
                passwordInput.value = '';
                this.resetVisibilityField('unlock-password', 'toggle-unlock-password');
                this.hideLockScreen();
                this.completeLogin(userData, vaultData, password, usedRecovery);
            };

            if (vaultData.settings && vaultData.settings.twoFactorEnabled) {
                this.prompt2FAForLogin(vaultData, (verified, usedRecovery) => {
                    if (verified) finishUnlock(usedRecovery);
                });
            } else {
                finishUnlock(false);
            }
        } catch (error) {
            this.showNotification('Failed to unlock vault', 'error');
        }
    }

    completeLogin(userData, vaultData, password, needsPersist = false) {
        this.state.isLoggedIn = true;
        this.state.currentUser = userData;
        this.state.passwords = Array.isArray(vaultData.passwords) ? vaultData.passwords : [];
        this.state.cards = Array.isArray(vaultData.cards) ? vaultData.cards : [];
        this.state.notes = Array.isArray(vaultData.notes) ? vaultData.notes : [];
        this.state.trash = Array.isArray(vaultData.trash) ? vaultData.trash : [];
        this.state.auditLog = Array.isArray(vaultData.auditLog) ? vaultData.auditLog : [];
        this.state.settings = {
            theme: localStorage.getItem('securepass_theme') || 'dark',
            autoLock: true,
            autoLockTime: 5,
            breachAlerts: true,
            defaultLength: 16,
            clearClipboard: true,
            autofill: true,
            breachCheck: true,
            analytics: false,
            vaultView: 'grid',
            ...(vaultData.settings || {})
        };
        this.state.masterKey = password;
        this.state.vaultLocked = false;
        this.state.viewMode = this.state.settings.vaultView === 'list' ? 'list' : 'grid';

        let needsIdRepair = Boolean(needsPersist);
        const seenIds = new Set();
        this.state.passwords.forEach((p, idx) => {
            const hasValidId = p.id !== undefined && p.id !== null && String(p.id).trim() !== '' && String(p.id) !== 'undefined' && String(p.id) !== 'null';
            let normalizedId = hasValidId ? String(p.id) : `entry_${Date.now()}_${idx}_${CryptoVault.randomInt(10000)}`;
            if (typeof p.id !== 'string' || !hasValidId || seenIds.has(normalizedId)) {
                while (seenIds.has(normalizedId)) {
                    normalizedId = `entry_${Date.now()}_${idx}_${CryptoVault.randomInt(10000)}`;
                }
                p.id = normalizedId;
                needsIdRepair = true;
            }
            seenIds.add(p.id);
            if (!p.createdAt) {
                p.createdAt = new Date().toISOString();
                needsIdRepair = true;
            }
            p.strength = this.calculatePasswordStrength(p.password || '');
        });
        this.logAudit('Vault unlocked', false);
        if (needsIdRepair) {
            this.saveVault();
        }

        this.applyTheme(this.state.settings.theme);
        this.setVaultViewMode(this.state.viewMode, false);
        this.loadSettingsIntoUI();
        this.updateSecurityCenterDisplay();
        this.updateSidebarBadges();

        document.getElementById('user-name').textContent = userData.name;
        document.getElementById('user-avatar').textContent = this.getInitials(userData.name);
        document.getElementById('vault-status').textContent = 'Unlocked';

        this.showAppScreen();
        this.showNotification('Vault unlocked successfully!', 'success');

        if (this.state.settings.autoLock !== false) {
            this.startAutoLockTimer();
        }
        this.runLocalBreachScan();
    }

    handleLogout() {
        this.clearSensitiveMemory();
        this.state.isLoggedIn = false;
        this.state.currentUser = null;
        this.state.settings = {};

        if (this.state.autoLockTimer) {
            clearTimeout(this.state.autoLockTimer);
            this.state.autoLockTimer = null;
        }

        this.closeMobileSidebar();
        this.closeAllModals();
        this.hideLockScreen();
        this.showLoginScreen();
        this.showNotification('Logged out successfully', 'success');
    }

    clearSensitiveMemory() {
        this.state.masterKey = null;
        this.state.passwords = [];
        this.state.cards = [];
        this.state.notes = [];
        this.state.trash = [];
        this.state.auditLog = [];
        this.state.vaultLocked = true;
        this.state.breachedIds.clear();
        this.state.selectMode = false;
        this.state.selectedIds.clear();
        this.state.generatedHistory = [];
        this.state.currentGeneratedPassword = '';
        this.renderGeneratorHistory();
        this.stopAuthHubTimer();

        if (this.state.totpViewTimer) {
            clearInterval(this.state.totpViewTimer);
            this.state.totpViewTimer = null;
        }

        ['password-vault', 'recent-passwords', 'view-password-body', 'authenticator-grid', 'cards-grid', 'notes-grid', 'trash-list', 'audit-log-list'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = '';
        });
    }

    startAutoLockTimer() {
        if (this.state.autoLockTimer) {
            clearTimeout(this.state.autoLockTimer);
        }
        const lockTime = (this.state.settings.autoLockTime || 5) * 60 * 1000;
        this.state.autoLockTimer = setTimeout(() => {
            this.lockVault(true);
        }, lockTime);
    }

    resetAutoLock() {
        if (this.state.isLoggedIn && !this.state.vaultLocked && this.state.settings.autoLock !== false) {
            this.startAutoLockTimer();
        }
    }

    lockVault(dueToInactivity = false) {
        if (!this.state.isLoggedIn) return;
        const userEmail = this.state.currentUser ? this.state.currentUser.email : '';
        this.closeMobileSidebar();
        this.closeAllModals();
        this.clearSensitiveMemory();

        const statusEl = document.getElementById('vault-status');
        if (statusEl) statusEl.textContent = 'Locked';

        if (this.state.autoLockTimer) {
            clearTimeout(this.state.autoLockTimer);
            this.state.autoLockTimer = null;
        }

        this.showLockScreen(userEmail);
        this.showNotification(
            dueToInactivity ? 'Vault locked due to inactivity' : 'Vault locked',
            'info'
        );
    }

    showLockScreen(email) {
        const lockScreen = document.getElementById('lock-screen');
        const emailEl = document.getElementById('lock-user-email');
        const passwordEl = document.getElementById('unlock-password');
        if (emailEl) {
            emailEl.textContent = email ? `Locked account: ${email}` : 'Locked for your security';
        }
        if (passwordEl) passwordEl.value = '';
        if (lockScreen) {
            lockScreen.classList.add('active');
            lockScreen.setAttribute('aria-hidden', 'false');
        }
    }

    hideLockScreen() {
        const lockScreen = document.getElementById('lock-screen');
        if (lockScreen) {
            lockScreen.classList.remove('active');
            lockScreen.setAttribute('aria-hidden', 'true');
        }
    }

    // ---------- Navigation & Modals ----------

    switchPage(page) {
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.remove('active');
        });
        const activeNav = document.querySelector(`.nav-item[data-page="${page}"]`);
        if (activeNav) activeNav.classList.add('active');

        document.querySelectorAll('.page').forEach(pageElement => {
            pageElement.classList.remove('active');
        });
        const activePage = document.getElementById(`${page}-page`);
        if (activePage) activePage.classList.add('active');

        this.state.currentPage = page;
        if (page !== 'authenticator') {
            this.stopAuthHubTimer();
        }

        if (page === 'vault') {
            this.renderFilteredVault();
        } else if (page === 'dashboard') {
            this.updateDashboard();
        } else if (page === 'security') {
            this.updateSecurityStatus();
            this.refreshSecurityReport();
            this.renderAuditLog();
        } else if (page === 'authenticator') {
            this.renderAuthenticatorHub();
            this.startAuthHubTimer();
        } else if (page === 'wallet') {
            this.renderWallet();
        } else if (page === 'trash') {
            this.renderTrash();
        }
    }

    showAddPasswordModal(prefilledPassword = '') {
        if (this.state.vaultLocked) {
            this.showNotification('Unlock your vault first', 'error');
            return;
        }
        document.getElementById('password-form').reset();
        document.getElementById('password-category').value = 'Personal';
        document.getElementById('password-favorite').checked = false;
        this.resetVisibilityField('password-value', 'toggle-password-visibility');

        const validPrefill = prefilledPassword && !prefilledPassword.startsWith('Click Generate') ? prefilledPassword : '';
        if (validPrefill) {
            document.getElementById('password-value').value = validPrefill;
        }
        this.checkPasswordStrength(validPrefill, 'add-strength-fill', 'add-strength-label');

        document.getElementById('add-password-modal').classList.add('active');
        document.getElementById('password-title').focus();
    }

    findPasswordById(passwordId) {
        const target = String(passwordId);
        return this.state.passwords.find(p => String(p.id) === target);
    }

    showEditPasswordModal(passwordId) {
        if (this.state.vaultLocked) return;
        const password = this.findPasswordById(passwordId);
        if (!password) return;

        document.getElementById('edit-password-id').value = password.id;
        document.getElementById('edit-password-title').value = password.title;
        document.getElementById('edit-password-url').value = password.url || '';
        document.getElementById('edit-password-username').value = password.username;
        document.getElementById('edit-password-category').value = password.category || 'Personal';
        document.getElementById('edit-password-value').value = password.password;
        document.getElementById('edit-password-totp').value = password.totpSecret || '';
        document.getElementById('edit-password-notes').value = password.notes || '';
        document.getElementById('edit-password-favorite').checked = Boolean(password.favorite);
        this.resetVisibilityField('edit-password-value', 'toggle-edit-password');
        this.checkPasswordStrength(password.password || '', 'edit-strength-fill', 'edit-strength-label');

        document.getElementById('edit-password-modal').classList.add('active');
    }

    closeAllModals() {
        document.querySelectorAll('.modal').forEach(modal => {
            modal.classList.remove('active');
        });
        document.querySelectorAll('.dynamic-modal').forEach(modal => {
            modal.remove();
        });
        if (this.state.totpViewTimer) {
            clearInterval(this.state.totpViewTimer);
            this.state.totpViewTimer = null;
        }
    }

    // ---------- Vault CRUD & Persistence ----------

    normalizeTotpSecret(secret) {
        const clean = String(secret || '').toUpperCase().replace(/[\s-]/g, '');
        if (!clean) return '';
        if (typeof SecureTOTP !== 'undefined' && !SecureTOTP.isValidSecret(clean)) {
            return null;
        }
        return clean;
    }

    async savePassword() {
        if (this.state.vaultLocked || !this.state.masterKey) return;

        const title = document.getElementById('password-title').value.trim();
        const rawUrl = document.getElementById('password-url').value.trim();
        const username = document.getElementById('password-username').value.trim();
        const category = document.getElementById('password-category').value;
        const password = document.getElementById('password-value').value;
        const rawTotp = document.getElementById('password-totp').value;
        const notes = document.getElementById('password-notes').value.trim();
        const favorite = document.getElementById('password-favorite').checked;

        if (!title || !username || !password) {
            this.showNotification('Please fill in all required fields', 'error');
            return;
        }

        const urlResult = this.parseAndValidateFormUrl(rawUrl);
        if (!urlResult.valid) {
            this.showNotification('Please enter a valid http/https website URL', 'error');
            return;
        }

        const totpSecret = this.normalizeTotpSecret(rawTotp);
        if (totpSecret === null) {
            this.showNotification('Invalid Base32 2FA/TOTP secret key', 'error');
            return;
        }

        const now = new Date().toISOString();
        const newPassword = {
            id: `${Date.now()}_${CryptoVault.randomInt(10000)}`,
            title,
            url: urlResult.url,
            username,
            category,
            password,
            totpSecret,
            notes,
            favorite,
            strength: this.calculatePasswordStrength(password),
            createdAt: now,
            updatedAt: now
        };

        this.state.passwords.unshift(newPassword);
        this.logAudit(`Added login "${title}"`, false);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.updateSidebarBadges();

        this.closeAllModals();
        this.showNotification('Password saved successfully', 'success');
        this.checkSinglePasswordBreach(newPassword);
    }

    async updatePassword() {
        if (this.state.vaultLocked || !this.state.masterKey) return;

        const id = document.getElementById('edit-password-id').value;
        const title = document.getElementById('edit-password-title').value.trim();
        const rawUrl = document.getElementById('edit-password-url').value.trim();
        const username = document.getElementById('edit-password-username').value.trim();
        const category = document.getElementById('edit-password-category').value;
        const password = document.getElementById('edit-password-value').value;
        const rawTotp = document.getElementById('edit-password-totp').value;
        const notes = document.getElementById('edit-password-notes').value.trim();
        const favorite = document.getElementById('edit-password-favorite').checked;

        if (!title || !username || !password) {
            this.showNotification('Please fill in all required fields', 'error');
            return;
        }

        const urlResult = this.parseAndValidateFormUrl(rawUrl);
        if (!urlResult.valid) {
            this.showNotification('Please enter a valid http/https website URL', 'error');
            return;
        }

        const totpSecret = this.normalizeTotpSecret(rawTotp);
        if (totpSecret === null) {
            this.showNotification('Invalid Base32 2FA/TOTP secret key', 'error');
            return;
        }

        const index = this.state.passwords.findIndex(p => String(p.id) === String(id));
        if (index === -1) {
            this.showNotification('Password not found', 'error');
            return;
        }

        const existing = this.state.passwords[index];
        const history = Array.isArray(existing.passwordHistory) ? [...existing.passwordHistory] : [];
        if (existing.password && existing.password !== password) {
            history.unshift({
                password: existing.password,
                changedAt: existing.updatedAt || existing.createdAt || new Date().toISOString()
            });
            if (history.length > 5) history.length = 5;
        }

        const updatedEntry = {
            ...existing,
            title,
            url: urlResult.url,
            username,
            category,
            password,
            totpSecret,
            notes,
            favorite,
            passwordHistory: history,
            strength: this.calculatePasswordStrength(password),
            updatedAt: new Date().toISOString()
        };

        this.state.passwords[index] = updatedEntry;
        this.state.breachedIds.delete(id);
        this.logAudit(`Updated login "${title}"`, false);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.updateSidebarBadges();

        this.closeAllModals();
        this.showNotification('Password updated successfully', 'success');
        this.checkSinglePasswordBreach(updatedEntry);
    }

    duplicatePasswordEntry(passwordId) {
        if (this.state.vaultLocked) return;
        const entry = this.findPasswordById(passwordId);
        if (!entry) return;
        this.showAddPasswordModal(entry.password || '');
        document.getElementById('password-title').value = `${entry.title} (Copy)`;
        document.getElementById('password-url').value = entry.url || '';
        document.getElementById('password-username').value = entry.username || '';
        document.getElementById('password-category').value = entry.category || 'Personal';
        document.getElementById('password-totp').value = entry.totpSecret || '';
        document.getElementById('password-notes').value = entry.notes || '';
        document.getElementById('password-favorite').checked = Boolean(entry.favorite);
    }

    deletePassword() {
        const id = document.getElementById('edit-password-id').value;
        this.deletePasswordById(id);
    }

    async deletePasswordById(id) {
        if (this.state.vaultLocked || !this.state.masterKey) return;
        const entry = this.findPasswordById(id);
        if (!entry) return;
        const confirmed = await this.showConfirmModal({
            title: 'Move to Trash?',
            message: `Move "${entry.title}" to Trash? You can restore it anytime from the Trash tab.`,
            confirmText: 'Move to Trash',
            danger: true
        });
        if (!confirmed) return;

        this.state.passwords = this.state.passwords.filter(p => String(p.id) !== String(id));
        this.state.breachedIds.delete(String(id));
        this.state.breachedIds.delete(id);
        this.state.trash.unshift({
            trashId: `tr_${Date.now()}_${CryptoVault.randomInt(10000)}`,
            itemType: 'password',
            deletedAt: new Date().toISOString(),
            item: entry
        });
        this.logAudit(`Moved "${entry.title}" to Trash`, false);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.updateSidebarBadges();

        this.closeAllModals();
        this.showNotification('Moved to Trash', 'info');
    }

    setVaultViewMode(mode, persist = true) {
        const normalized = mode === 'list' ? 'list' : 'grid';
        this.state.viewMode = normalized;
        const vaultEl = document.getElementById('password-vault');
        if (vaultEl) {
            vaultEl.classList.toggle('list-view', normalized === 'list');
        }
        document.querySelectorAll('[data-view-mode]').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-view-mode') === normalized);
        });
        if (persist && this.state.isLoggedIn && !this.state.vaultLocked) {
            this.state.settings.vaultView = normalized;
            this.scheduleSaveVault();
        }
    }

    toggleSelectMode() {
        if (this.state.vaultLocked || this.state.passwords.length === 0) return;
        this.state.selectMode = !this.state.selectMode;
        if (!this.state.selectMode) {
            this.state.selectedIds.clear();
        }
        this.renderFilteredVault();
    }

    exitSelectMode() {
        this.state.selectMode = false;
        this.state.selectedIds.clear();
        this.renderFilteredVault();
    }

    toggleSelectAllVisible() {
        const cards = Array.from(document.querySelectorAll('#password-vault .password-card[data-id]'));
        if (cards.length === 0) return;
        const allSelected = cards.every(card => this.state.selectedIds.has(card.dataset.id));
        cards.forEach(card => {
            const idStr = card.dataset.id;
            if (allSelected) {
                this.state.selectedIds.delete(idStr);
                card.classList.remove('selected');
                const cb = card.querySelector('.card-select-checkbox');
                if (cb) cb.checked = false;
            } else {
                this.state.selectedIds.add(idStr);
                card.classList.add('selected');
                const cb = card.querySelector('.card-select-checkbox');
                if (cb) cb.checked = true;
            }
        });
        this.updateBulkBarUI();
    }

    toggleCardSelection(passwordId) {
        const idStr = String(passwordId);
        if (this.state.selectedIds.has(idStr)) {
            this.state.selectedIds.delete(idStr);
        } else {
            this.state.selectedIds.add(idStr);
        }
        const card = document.querySelector(`#password-vault .password-card[data-id="${CSS.escape(idStr)}"]`);
        if (card) {
            const isSelected = this.state.selectedIds.has(idStr);
            card.classList.toggle('selected', isSelected);
            const cb = card.querySelector('.card-select-checkbox');
            if (cb) cb.checked = isSelected;
        }
        this.updateBulkBarUI();
    }

    updateBulkBarUI() {
        const bulkBar = document.getElementById('vault-bulk-bar');
        const toggleBtn = document.getElementById('toggle-select-mode');
        const countEl = document.getElementById('bulk-selected-count');
        const deleteSelectedBtn = document.getElementById('delete-selected-btn');

        const hasPasswords = this.state.passwords.length > 0;
        if (toggleBtn) {
            toggleBtn.disabled = !hasPasswords;
            toggleBtn.classList.toggle('active', this.state.selectMode && hasPasswords);
        }

        if (!bulkBar) return;
        if (!this.state.selectMode || !hasPasswords) {
            bulkBar.style.display = 'none';
            return;
        }

        bulkBar.style.display = 'flex';
        const totalSelected = this.state.selectedIds.size;

        if (countEl) {
            countEl.textContent = `${totalSelected} selected`;
        }
        if (deleteSelectedBtn) {
            deleteSelectedBtn.disabled = totalSelected === 0;
        }
    }

    async deleteSelectedPasswords() {
        if (this.state.vaultLocked || !this.state.masterKey) return;
        const count = this.state.selectedIds.size;
        if (count === 0) return;

        const confirmed = await this.showConfirmModal({
            title: 'Move Selected to Trash?',
            message: `Move ${count} selected password${count === 1 ? '' : 's'} to Trash? You can restore them later.`,
            confirmText: `Move ${count}`,
            danger: true
        });
        if (!confirmed) return;

        const now = new Date().toISOString();
        const remaining = [];
        this.state.passwords.forEach(p => {
            if (this.state.selectedIds.has(String(p.id))) {
                this.state.trash.unshift({
                    trashId: `tr_${Date.now()}_${CryptoVault.randomInt(10000)}`,
                    itemType: 'password',
                    deletedAt: now,
                    item: p
                });
            } else {
                remaining.push(p);
            }
        });
        this.state.passwords = remaining;
        this.state.selectedIds.forEach(id => this.state.breachedIds.delete(id));
        this.state.selectedIds.clear();
        this.state.selectMode = false;
        this.logAudit(`Moved ${count} login(s) to Trash`, false);

        await this.saveVault();
        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.updateSidebarBadges();
        this.showNotification(`Moved ${count} password${count === 1 ? '' : 's'} to Trash`, 'info');
    }

    async toggleFavorite(passwordId) {
        if (this.state.vaultLocked || !this.state.masterKey) return;
        const item = this.findPasswordById(passwordId);
        if (!item) return;

        item.favorite = !item.favorite;
        item.updatedAt = new Date().toISOString();
        await this.saveVault();
        this.renderFilteredVault();
        this.showNotification(item.favorite ? 'Added to favorites' : 'Removed from favorites', 'info');
    }

    scheduleSaveVault() {
        if (this.saveDebounceTimer) clearTimeout(this.saveDebounceTimer);
        this.saveDebounceTimer = setTimeout(() => {
            this.saveVault();
        }, 250);
    }

    saveVault() {
        if (this.state.vaultLocked || !this.state.masterKey) {
            return Promise.resolve();
        }
        const vaultData = {
            passwords: this.state.passwords,
            cards: this.state.cards,
            notes: this.state.notes,
            trash: this.state.trash,
            auditLog: this.state.auditLog,
            settings: this.state.settings
        };
        const key = this.state.masterKey;
        const serialized = JSON.stringify(vaultData);

        this.saveQueue = this.saveQueue.then(async () => {
            const encryptedVault = await CryptoVault.encrypt(serialized, key);
            localStorage.setItem('securepass_vault', encryptedVault);
        }).catch(err => {
            console.error('Vault save failed:', err);
            this.showNotification('Failed to encrypt and save vault', 'error');
        });
        return this.saveQueue;
    }

    // ---------- Vault Rendering, Filtering, Sorting & Search ----------

    getReusedPasswordIds() {
        const counts = new Map();
        this.state.passwords.forEach(p => {
            if (!p.password) return;
            counts.set(p.password, (counts.get(p.password) || 0) + 1);
        });
        const reusedIds = new Set();
        this.state.passwords.forEach(p => {
            if (counts.get(p.password) > 1) {
                reusedIds.add(p.id);
            }
        });
        return reusedIds;
    }

    isOldPassword(entry) {
        const refDate = new Date(entry.updatedAt || entry.createdAt);
        if (Number.isNaN(refDate.getTime())) return false;
        const sixMonthsAgo = new Date();
        sixMonthsAgo.setMonth(sixMonthsAgo.getMonth() - 6);
        return refDate < sixMonthsAgo;
    }

    loadPasswords() {
        const countBadge = document.getElementById('password-count');
        if (countBadge) countBadge.textContent = this.state.passwords.length;
        this.renderFilteredVault();
    }

    filterPasswords(filter) {
        this.state.activeFilter = filter || 'all';
        document.querySelectorAll('#vault-page .filter-tab').forEach(tab => {
            tab.classList.toggle('active', tab.getAttribute('data-filter') === this.state.activeFilter);
        });
        this.renderFilteredVault();
    }

    handleSearchInput(query, fromGlobal = false) {
        this.state.searchQuery = query || '';
        const globalInput = document.getElementById('global-search');
        const vaultInput = document.getElementById('vault-search');
        const clearBtn = document.getElementById('clear-global-search');
        if (globalInput && globalInput.value !== this.state.searchQuery) {
            globalInput.value = this.state.searchQuery;
        }
        if (vaultInput && vaultInput.value !== this.state.searchQuery) {
            vaultInput.value = this.state.searchQuery;
        }
        if (clearBtn) {
            clearBtn.style.display = this.state.searchQuery.length > 0 ? 'inline-flex' : 'none';
        }
        if (fromGlobal && this.state.searchQuery.trim() && this.state.currentPage !== 'vault') {
            this.switchPage('vault');
            return;
        }
        this.renderFilteredVault();
    }

    renderFilteredVault() {
        const vaultContainer = document.getElementById('password-vault');
        if (!vaultContainer) return;

        if (this.state.passwords.length === 0) {
            this.state.selectMode = false;
            this.state.selectedIds.clear();
            this.updateBulkBarUI();
            vaultContainer.innerHTML = `
                <div class="empty-state" style="grid-column: 1 / -1;">
                    <div class="empty-icon">
                        <i class="fas fa-key"></i>
                    </div>
                    <h3>No passwords yet</h3>
                    <p>Start by adding your first password to the vault.</p>
                    <button type="button" class="btn btn-primary" id="add-first-password-vault">
                        <i class="fas fa-plus"></i> Add Password
                    </button>
                </div>
            `;
            const addBtn = document.getElementById('add-first-password-vault');
            if (addBtn) {
                addBtn.addEventListener('click', () => this.showAddPasswordModal());
            }
            return;
        }

        let list = [...this.state.passwords];
        const reusedIds = this.getReusedPasswordIds();

        switch (this.state.activeFilter) {
            case 'favorites':
                list = list.filter(p => p.favorite);
                break;
            case 'weak':
                list = list.filter(p => p.strength < 5);
                break;
            case 'reused':
                list = list.filter(p => reusedIds.has(p.id));
                break;
            case 'old':
                list = list.filter(p => this.isOldPassword(p));
                break;
            case 'breached':
                list = list.filter(p => this.state.breachedIds.has(p.id));
                break;
            case 'recent':
                list.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
                break;
            default:
                break;
        }

        if (this.state.activeCategory && this.state.activeCategory !== 'all') {
            list = list.filter(p => p.category === this.state.activeCategory);
        }

        const q = this.state.searchQuery.trim().toLowerCase();
        if (q) {
            list = list.filter(p =>
                (p.title || '').toLowerCase().includes(q) ||
                (p.username || '').toLowerCase().includes(q) ||
                (p.url || '').toLowerCase().includes(q) ||
                (p.category || '').toLowerCase().includes(q) ||
                (p.notes || '').toLowerCase().includes(q)
            );
        }

        if (this.state.activeFilter !== 'recent') {
            switch (this.state.sortBy) {
                case 'title':
                    list.sort((a, b) => (a.title || '').localeCompare(b.title || ''));
                    break;
                case 'strength-asc':
                    list.sort((a, b) => (a.strength || 0) - (b.strength || 0));
                    break;
                case 'strength-desc':
                    list.sort((a, b) => (b.strength || 0) - (a.strength || 0));
                    break;
                case 'updated':
                    list.sort((a, b) => new Date(b.updatedAt || b.createdAt) - new Date(a.updatedAt || a.createdAt));
                    break;
                case 'newest':
                default:
                    list.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
                    break;
            }
        }

        this.displayFilteredPasswords(list);
    }

    displayFilteredPasswords(passwords) {
        const vaultContainer = document.getElementById('password-vault');
        vaultContainer.innerHTML = '';
        this.updateBulkBarUI();

        if (passwords.length === 0) {
            vaultContainer.innerHTML = `
                <div class="empty-state" style="grid-column: 1 / -1;">
                    <div class="empty-icon">
                        <i class="fas fa-search"></i>
                    </div>
                    <h3>No passwords found</h3>
                    <p>Try a different filter, category, or search term.</p>
                </div>
            `;
            return;
        }

        passwords.forEach(password => {
            vaultContainer.appendChild(this.createPasswordCard(password));
        });
    }

    createPasswordCard(password) {
        const idStr = String(password.id);
        const isSelected = this.state.selectMode && this.state.selectedIds.has(idStr);
        const card = document.createElement('div');
        card.className = `password-card${isSelected ? ' selected' : ''}`;
        card.dataset.id = idStr;

        const safeUrl = this.sanitizeUrl(password.url);
        let domain = '';
        if (safeUrl) {
            try {
                domain = new URL(safeUrl).hostname.replace(/^www\./, '');
            } catch (e) {
                domain = '';
            }
        }

        const strength = typeof password.strength === 'number'
            ? password.strength
            : this.calculatePasswordStrength(password.password || '');
        let strengthClass = 'weak';
        let strengthText = 'Weak';
        if (strength >= 8) {
            strengthClass = 'strong';
            strengthText = 'Strong';
        } else if (strength >= 5) {
            strengthClass = 'medium';
            strengthText = 'Medium';
        }

        const safeTitle = this.escapeHTML(password.title);
        const safeUsername = this.escapeHTML(password.username);
        const safeCategory = this.escapeHTML(password.category || 'Personal');
        const initial = this.escapeHTML((password.title || '?').charAt(0).toUpperCase());
        const avatarHue = this.getAvatarHue(domain || password.title);
        const isBreached = this.state.breachedIds.has(password.id);
        const showHelpers = this.state.settings.autofill !== false;

        card.innerHTML = `
            <div class="password-card-header">
                <div class="password-card-title">
                    ${this.state.selectMode ? `<input type="checkbox" class="card-select-checkbox" aria-label="Select ${safeTitle}" ${isSelected ? 'checked' : ''}>` : ''}
                    <div class="password-icon" style="--avatar-hue: ${avatarHue};">${initial}</div>
                    <h3 title="${safeTitle}">${safeTitle}</h3>
                </div>
                <button type="button" class="favorite-btn ${password.favorite ? 'active' : ''}" title="Toggle favorite" aria-label="Toggle favorite">
                    <i class="${password.favorite ? 'fas' : 'far'} fa-star"></i>
                </button>
            </div>

            ${safeUrl && showHelpers ? `<a href="${this.escapeHTML(safeUrl)}" target="_blank" rel="noopener noreferrer" class="password-card-url">${this.escapeHTML(domain || safeUrl)} <i class="fas fa-external-link-alt" style="font-size: 11px;"></i></a>` : ''}

            <div class="password-card-details">
                <div class="password-card-field">
                    <label>Username</label>
                    <div class="value">
                        <span>${safeUsername}</span>
                        ${showHelpers ? `<button type="button" class="copy-btn copy-username-btn" title="Copy username" aria-label="Copy username"><i class="fas fa-copy"></i></button>` : ''}
                    </div>
                </div>
                <div class="password-card-field">
                    <label>Password</label>
                    <div class="value">
                        <span class="password-hidden">••••••••</span>
                        <div style="display: flex; align-items: center; gap: 2px; flex-shrink: 0;">
                            ${showHelpers ? `<button type="button" class="copy-btn copy-password-btn" title="Copy password" aria-label="Copy password"><i class="fas fa-copy"></i></button>` : ''}
                            <button type="button" class="copy-btn show-password" title="Reveal password" aria-label="Reveal password">
                                <i class="fas fa-eye"></i>
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            <div class="password-card-actions">
                <div class="card-badges">
                    <span class="category-badge">${safeCategory}</span>
                    <span class="strength-badge ${strengthClass}">${strengthText}</span>
                    ${password.totpSecret ? '<span class="totp-pill"><i class="fas fa-mobile-alt"></i> 2FA</span>' : ''}
                    ${isBreached ? '<span class="strength-badge weak"><i class="fas fa-exclamation-triangle"></i> Breached</span>' : ''}
                </div>
                <button type="button" class="btn btn-secondary edit-password">
                    <i class="fas fa-edit"></i> Edit
                </button>
            </div>
        `;

        const urlLink = card.querySelector('.password-card-url');
        if (urlLink) {
            urlLink.addEventListener('click', (e) => e.stopPropagation());
        }

        card.querySelector('.favorite-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            this.toggleFavorite(password.id);
        });

        const copyUserBtn = card.querySelector('.copy-username-btn');
        if (copyUserBtn) {
            copyUserBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                this.copyToClipboard(password.username, false, copyUserBtn);
            });
        }

        const copyPassBtn = card.querySelector('.copy-password-btn');
        if (copyPassBtn) {
            copyPassBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                this.copyToClipboard(password.password, true, copyPassBtn);
            });
        }

        const revealBtn = card.querySelector('.show-password');
        revealBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.togglePasswordVisibilityInCard(password.id, revealBtn);
        });

        card.querySelector('.edit-password').addEventListener('click', (e) => {
            e.stopPropagation();
            this.showEditPasswordModal(password.id);
        });

        const selectCheckbox = card.querySelector('.card-select-checkbox');
        if (selectCheckbox) {
            selectCheckbox.addEventListener('click', (e) => {
                e.stopPropagation();
                this.toggleCardSelection(password.id);
            });
        }

        card.addEventListener('click', () => {
            if (this.state.selectMode) {
                this.toggleCardSelection(password.id);
                return;
            }
            this.showPasswordDetails(password.id);
        });

        return card;
    }

    togglePasswordVisibilityInCard(passwordId, button) {
        const password = this.findPasswordById(passwordId);
        if (!password) return;

        const icon = button.querySelector('i');
        const passwordSpan = button.closest('.password-card-field').querySelector('.password-hidden');

        if (passwordSpan.dataset.revealed !== 'true') {
            passwordSpan.textContent = password.password;
            passwordSpan.dataset.revealed = 'true';
            icon.classList.remove('fa-eye');
            icon.classList.add('fa-eye-slash');

            setTimeout(() => {
                if (passwordSpan.dataset.revealed === 'true') {
                    passwordSpan.textContent = '••••••••';
                    passwordSpan.dataset.revealed = 'false';
                    icon.classList.remove('fa-eye-slash');
                    icon.classList.add('fa-eye');
                }
            }, 10000);
        } else {
            passwordSpan.textContent = '••••••••';
            passwordSpan.dataset.revealed = 'false';
            icon.classList.remove('fa-eye-slash');
            icon.classList.add('fa-eye');
        }
    }

    showPasswordDetails(passwordId) {
        if (this.state.vaultLocked) return;
        const entry = this.findPasswordById(passwordId);
        if (!entry) return;

        const modal = document.getElementById('view-password-modal');
        modal.dataset.passwordId = entry.id;

        const iconEl = document.getElementById('view-password-icon');
        iconEl.textContent = (entry.title || '?').charAt(0).toUpperCase();
        iconEl.style.setProperty('--avatar-hue', String(this.getAvatarHue(entry.url || entry.title)));
        document.getElementById('view-password-title').textContent = entry.title;
        document.getElementById('view-password-category').textContent = entry.category || 'Personal';

        const safeUrl = this.sanitizeUrl(entry.url);
        const analysis = this.analyzePasswordStrength(entry.password || '');
        const createdText = entry.createdAt ? new Date(entry.createdAt).toLocaleString() : 'Unknown';
        const updatedText = entry.updatedAt ? new Date(entry.updatedAt).toLocaleString() : createdText;

        const body = document.getElementById('view-password-body');
        body.innerHTML = `
            ${safeUrl ? `
                <div class="detail-row">
                    <label>Website</label>
                    <div class="detail-value-box">
                        <a href="${this.escapeHTML(safeUrl)}" target="_blank" rel="noopener noreferrer" style="color: var(--primary-light); text-decoration: none;">${this.escapeHTML(safeUrl)}</a>
                        <button type="button" class="copy-btn" id="view-copy-url" title="Copy URL"><i class="fas fa-copy"></i></button>
                    </div>
                </div>
            ` : ''}
            <div class="detail-row">
                <label>Username / Email</label>
                <div class="detail-value-box">
                    <span>${this.escapeHTML(entry.username)}</span>
                    <button type="button" class="copy-btn" id="view-copy-username" title="Copy username"><i class="fas fa-copy"></i></button>
                </div>
            </div>
            <div class="detail-row">
                <label>Password (${this.escapeHTML(analysis.label)})</label>
                <div class="detail-value-box">
                    <span id="view-secret-password">••••••••••••</span>
                    <div style="display: flex; gap: 4px;">
                        <button type="button" class="copy-btn" id="view-toggle-password" title="Reveal password"><i class="fas fa-eye"></i></button>
                        <button type="button" class="copy-btn" id="view-copy-password" title="Copy password"><i class="fas fa-copy"></i></button>
                    </div>
                </div>
            </div>
            ${entry.totpSecret ? `
                <div class="detail-row">
                    <label>2FA Authenticator Code</label>
                    <div class="totp-live-box">
                        <div class="totp-live-header">
                            <span class="totp-live-code" id="view-totp-code">------</span>
                            <div style="display: flex; align-items: center; gap: 10px;">
                                <span class="text-muted" id="view-totp-seconds">30s</span>
                                <button type="button" class="btn btn-secondary btn-sm" id="view-copy-totp">
                                    <i class="fas fa-copy"></i> Copy
                                </button>
                            </div>
                        </div>
                        <div class="totp-progress-bar">
                            <div class="totp-progress-fill" id="view-totp-progress" style="width: 100%;"></div>
                        </div>
                    </div>
                </div>
            ` : ''}
            ${entry.notes ? `
                <div class="detail-row">
                    <label>Notes</label>
                    <div class="detail-notes">${this.escapeHTML(entry.notes)}</div>
                </div>
            ` : ''}
            ${Array.isArray(entry.passwordHistory) && entry.passwordHistory.length > 0 ? `
                <div class="detail-row">
                    <label>Previous Password History (${entry.passwordHistory.length})</label>
                    <div class="password-history-list">
                        ${entry.passwordHistory.map((h, i) => `
                            <div class="history-entry-row">
                                <div>
                                    <span class="hist-secret" data-revealed="false">••••••••••</span>
                                    <div class="history-entry-date">${this.escapeHTML(new Date(h.changedAt).toLocaleString())}</div>
                                </div>
                                <div style="display: flex; gap: 4px;">
                                    <button type="button" class="copy-btn hist-toggle-btn" data-hist-idx="${i}" title="Reveal previous password"><i class="fas fa-eye"></i></button>
                                    <button type="button" class="copy-btn hist-copy-btn" data-hist-idx="${i}" title="Copy previous password"><i class="fas fa-copy"></i></button>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            ` : ''}
            <div class="detail-row" style="margin-bottom: 0;">
                <p class="text-muted">Created: ${this.escapeHTML(createdText)} &bull; Updated: ${this.escapeHTML(updatedText)}</p>
            </div>
        `;

        const copyUrlBtn = body.querySelector('#view-copy-url');
        if (copyUrlBtn) {
            copyUrlBtn.addEventListener('click', () => this.copyToClipboard(safeUrl, false, copyUrlBtn));
        }

        const copyUserBtn = body.querySelector('#view-copy-username');
        copyUserBtn.addEventListener('click', () => {
            this.copyToClipboard(entry.username, false, copyUserBtn);
        });

        const copyPassBtn = body.querySelector('#view-copy-password');
        copyPassBtn.addEventListener('click', () => {
            this.copyToClipboard(entry.password, true, copyPassBtn);
        });

        let revealed = false;
        const secretSpan = body.querySelector('#view-secret-password');
        const toggleBtn = body.querySelector('#view-toggle-password');
        toggleBtn.addEventListener('click', () => {
            revealed = !revealed;
            secretSpan.textContent = revealed ? entry.password : '••••••••••••';
            toggleBtn.querySelector('i').className = revealed ? 'fas fa-eye-slash' : 'fas fa-eye';
        });

        if (entry.totpSecret && typeof SecureTOTP !== 'undefined') {
            const updateTotpUI = () => {
                try {
                    const otp = SecureTOTP.getOtp(entry.totpSecret);
                    const remaining = SecureTOTP.getRemainingSeconds(30);
                    const codeEl = document.getElementById('view-totp-code');
                    const secEl = document.getElementById('view-totp-seconds');
                    const barEl = document.getElementById('view-totp-progress');
                    if (codeEl) codeEl.textContent = `${otp.slice(0, 3)} ${otp.slice(3)}`;
                    if (secEl) secEl.textContent = `${remaining}s`;
                    if (barEl) barEl.style.width = `${(remaining / 30) * 100}%`;
                } catch (e) {
                    // Invalid secret
                }
            };
            updateTotpUI();
            if (this.state.totpViewTimer) clearInterval(this.state.totpViewTimer);
            this.state.totpViewTimer = setInterval(updateTotpUI, 1000);

            const copyTotpBtn = body.querySelector('#view-copy-totp');
            copyTotpBtn.addEventListener('click', () => {
                const otp = SecureTOTP.getOtp(entry.totpSecret);
                this.copyToClipboard(otp, true, copyTotpBtn);
            });
        }

        body.querySelectorAll('.hist-toggle-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const idx = parseInt(btn.dataset.histIdx, 10);
                const histItem = entry.passwordHistory?.[idx];
                if (!histItem) return;
                const span = btn.closest('.history-entry-row').querySelector('.hist-secret');
                const isShown = span.dataset.revealed === 'true';
                span.dataset.revealed = isShown ? 'false' : 'true';
                span.textContent = isShown ? '••••••••••' : histItem.password;
                btn.querySelector('i').className = isShown ? 'fas fa-eye' : 'fas fa-eye-slash';
            });
        });
        body.querySelectorAll('.hist-copy-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const idx = parseInt(btn.dataset.histIdx, 10);
                const histItem = entry.passwordHistory?.[idx];
                if (histItem) this.copyToClipboard(histItem.password, true, btn);
            });
        });

        modal.classList.add('active');
    }

    // ---------- Dashboard & Security Analytics ----------

    computeHealthScore() {
        const total = this.state.passwords.length;
        const weak = this.state.passwords.filter(p => p.strength < 5).length;
        const reused = this.getReusedPasswordIds().size;
        const old = this.state.passwords.filter(p => this.isOldPassword(p)).length;
        const breached = this.state.breachedIds.size;

        let healthScore = 10;
        if (total > 0) {
            healthScore -= (weak / total) * 3.5;
            healthScore -= (reused / total) * 2.5;
            healthScore -= (old / total) * 1.5;
            healthScore -= (breached / total) * 3.5;
            if (!this.state.settings.twoFactorEnabled) healthScore -= 1;
        }
        healthScore = Math.max(0, Math.min(10, Math.round(healthScore)));
        return { healthScore, total, weak, reused, old, breached };
    }

    updateDashboard() {
        const totalEl = document.getElementById('total-passwords');
        if (totalEl) totalEl.textContent = this.state.passwords.length;

        const strongPasswords = this.state.passwords.filter(p => p.strength >= 8).length;
        const weakPasswords = this.state.passwords.filter(p => p.strength < 5).length;
        const oldPasswords = this.state.passwords.filter(p => this.isOldPassword(p)).length;

        document.getElementById('strong-passwords').textContent = strongPasswords;
        document.getElementById('weak-passwords').textContent = weakPasswords;
        document.getElementById('old-passwords').textContent = oldPasswords;

        this.updateDashboardHealthRing();
        this.updateRecentPasswords();
        this.updateSecurityAlerts();
        this.updateCategoryBreakdown();
        this.updateNotifications();
    }

    updateDashboardHealthRing() {
        const { healthScore, total } = this.computeHealthScore();
        const pct = total === 0 ? 100 : healthScore * 10;
        const ring = document.getElementById('dash-health-ring');
        const scoreEl = document.getElementById('dash-health-score');
        const gradeEl = document.getElementById('dash-health-grade');
        const summaryEl = document.getElementById('dash-health-summary');

        if (scoreEl) scoreEl.textContent = `${pct}%`;
        if (ring) {
            const circumference = 2 * Math.PI * 50; // 314.159
            const offset = circumference - (pct / 100) * circumference;
            ring.style.strokeDasharray = circumference.toFixed(2);
            ring.style.strokeDashoffset = offset.toFixed(2);
            ring.classList.remove('medium', 'weak');
            if (pct < 50) ring.classList.add('weak');
            else if (pct < 80) ring.classList.add('medium');
        }
        if (gradeEl) {
            gradeEl.className = `health-grade-pill ${pct >= 80 ? 'strong' : pct >= 50 ? 'medium' : 'weak'}`;
            gradeEl.textContent = total === 0 ? 'Vault Ready' : pct >= 80 ? 'Strong Posture' : pct >= 50 ? 'Fair Posture' : 'Needs Attention';
        }
        if (summaryEl) {
            if (total === 0) {
                summaryEl.textContent = 'Add your first login to begin monitoring credential health.';
            } else if (pct >= 80) {
                summaryEl.textContent = `Protected with AES-256-GCM across ${total} saved credential${total === 1 ? '' : 's'}.`;
            } else {
                summaryEl.textContent = 'Review flagged alerts to strengthen your vault security score.';
            }
        }
    }

    updateCategoryBreakdown() {
        const container = document.getElementById('category-breakdown');
        if (!container) return;

        const total = this.state.passwords.length;
        if (total === 0) {
            container.innerHTML = `<p class="text-muted">Category insights will appear once you add passwords.</p>`;
            return;
        }

        const counts = new Map();
        this.state.passwords.forEach(p => {
            const cat = p.category || 'Personal';
            counts.set(cat, (counts.get(cat) || 0) + 1);
        });

        const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
        container.innerHTML = sorted.map(([cat, count]) => {
            const pct = Math.round((count / total) * 100);
            return `
                <div class="cat-row">
                    <div class="cat-row-top">
                        <span>${this.escapeHTML(cat)}</span>
                        <span>${count} (${pct}%)</span>
                    </div>
                    <div class="cat-bar-track">
                        <div class="cat-bar-fill" style="width: ${pct}%;"></div>
                    </div>
                </div>
            `;
        }).join('');
    }

    updateRecentPasswords() {
        const container = document.getElementById('recent-passwords');
        if (!container) return;

        if (this.state.passwords.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <div class="empty-icon">
                        <i class="fas fa-key"></i>
                    </div>
                    <h3>No passwords yet</h3>
                    <p>Start by adding your first password to the vault.</p>
                    <button type="button" class="btn btn-primary" id="add-first-password-dyn">
                        <i class="fas fa-plus"></i> Add Password
                    </button>
                </div>
            `;
            const btn = document.getElementById('add-first-password-dyn');
            if (btn) btn.addEventListener('click', () => this.showAddPasswordModal());
            return;
        }

        const recent = [...this.state.passwords]
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
            .slice(0, 5);

        container.innerHTML = recent.map(password => {
            let strengthClass = 'weak';
            if (password.strength >= 8) strengthClass = 'strong';
            else if (password.strength >= 5) strengthClass = 'medium';

            const safeTitle = this.escapeHTML(password.title);
            const safeUser = this.escapeHTML(password.username);
            const safeId = this.escapeHTML(password.id);
            const initial = this.escapeHTML((password.title || '?').charAt(0).toUpperCase());
            const hue = this.getAvatarHue(password.url || password.title);

            return `
                <div class="password-item clickable-password" data-id="${safeId}">
                    <div class="password-icon" style="--avatar-hue: ${hue};">${initial}</div>
                    <div class="password-details">
                        <h4>${safeTitle}</h4>
                        <p>${safeUser}</p>
                    </div>
                    <div class="recent-item-meta">
                        <div class="password-strength" title="Strength score">
                            <div class="strength-dot ${strengthClass}"></div>
                            <div class="strength-dot ${strengthClass}"></div>
                            <div class="strength-dot ${strengthClass}"></div>
                        </div>
                        <button type="button" class="copy-btn recent-copy-btn" data-id="${safeId}" title="Copy password" aria-label="Copy password for ${safeTitle}">
                            <i class="fas fa-copy"></i>
                        </button>
                    </div>
                </div>
            `;
        }).join('');
    }

    computeSecurityAlerts() {
        const alerts = [];
        const weakCount = this.state.passwords.filter(p => p.strength < 5).length;
        const reusedIds = this.getReusedPasswordIds();
        const oldCount = this.state.passwords.filter(p => this.isOldPassword(p)).length;
        const breachedCount = this.state.breachedIds.size;

        if (breachedCount > 0 && this.state.settings.breachAlerts !== false) {
            alerts.push({
                severity: 'danger',
                icon: 'fa-shield-virus',
                title: 'Breached Password Detected',
                message: `${breachedCount} password${breachedCount > 1 ? 's' : ''} matched known compromised passwords.`,
                action: () => { this.switchPage('vault'); this.filterPasswords('breached'); }
            });
        }

        if (weakCount > 0) {
            alerts.push({
                severity: 'warning',
                icon: 'fa-exclamation-triangle',
                title: 'Weak Passwords Detected',
                message: `${weakCount} password${weakCount > 1 ? 's need' : ' needs'} stronger characters.`,
                action: () => { this.switchPage('vault'); this.filterPasswords('weak'); }
            });
        }

        if (reusedIds.size > 0) {
            alerts.push({
                severity: 'warning',
                icon: 'fa-clone',
                title: 'Password Reuse',
                message: `${reusedIds.size} vault entries share duplicate passwords.`,
                action: () => { this.switchPage('vault'); this.filterPasswords('reused'); }
            });
        }

        if (oldCount > 0) {
            alerts.push({
                severity: 'warning',
                icon: 'fa-history',
                title: 'Old Passwords',
                message: `${oldCount} password${oldCount > 1 ? 's haven\'t' : ' hasn\'t'} been updated in 6+ months.`,
                action: () => { this.switchPage('vault'); this.filterPasswords('old'); }
            });
        }

        if (!this.state.settings.twoFactorEnabled) {
            alerts.push({
                severity: 'info',
                icon: 'fa-mobile-alt',
                title: 'Enable Two-Factor Auth',
                message: 'Protect your vault login with a 2FA authenticator app.',
                action: () => { this.switchPage('security'); }
            });
        }

        return alerts;
    }

    updateSecurityAlerts() {
        const container = document.getElementById('security-alerts');
        if (!container) return;

        const alerts = this.computeSecurityAlerts();
        if (alerts.length === 0) {
            container.innerHTML = `
                <div class="password-item">
                    <div class="password-icon alert-success"><i class="fas fa-check"></i></div>
                    <div class="password-details">
                        <h4>Vault Looks Great</h4>
                        <p>No weak, reused, or outdated passwords found.</p>
                    </div>
                </div>
            `;
            return;
        }

        container.innerHTML = '';
        alerts.forEach(alert => {
            const el = document.createElement('div');
            el.className = 'password-item';
            const iconClass = alert.severity === 'danger' ? 'alert-danger' : alert.severity === 'warning' ? 'alert-warning' : '';
            el.innerHTML = `
                <div class="password-icon ${iconClass}"><i class="fas ${this.escapeHTML(alert.icon)}"></i></div>
                <div class="password-details">
                    <h4>${this.escapeHTML(alert.title)}</h4>
                    <p>${this.escapeHTML(alert.message)}</p>
                </div>
            `;
            el.addEventListener('click', alert.action);
            container.appendChild(el);
        });
    }

    updateNotifications() {
        const badge = document.getElementById('notification-count');
        const summary = document.getElementById('notification-summary');
        const listEl = document.getElementById('notification-panel-list');
        if (!badge || !listEl || !summary) return;

        const alerts = this.computeSecurityAlerts();
        const actionableAlerts = alerts.filter(a => a.severity !== 'info' || !this.state.settings.twoFactorEnabled);

        if (actionableAlerts.length > 0) {
            badge.textContent = actionableAlerts.length;
            badge.style.display = 'flex';
            summary.textContent = `${actionableAlerts.length} alert${actionableAlerts.length > 1 ? 's' : ''}`;
        } else {
            badge.style.display = 'none';
            summary.textContent = 'All clear';
        }

        listEl.innerHTML = '';
        if (actionableAlerts.length === 0) {
            listEl.innerHTML = `
                <div class="notification-panel-item success">
                    <i class="fas fa-check-circle"></i>
                    <div>
                        <h4>All systems secure</h4>
                        <p>No active security warnings for your vault.</p>
                    </div>
                </div>
            `;
            return;
        }

        actionableAlerts.forEach(alert => {
            const item = document.createElement('div');
            item.className = `notification-panel-item ${alert.severity}`;
            item.innerHTML = `
                <i class="fas ${this.escapeHTML(alert.icon)}"></i>
                <div>
                    <h4>${this.escapeHTML(alert.title)}</h4>
                    <p>${this.escapeHTML(alert.message)}</p>
                </div>
            `;
            item.addEventListener('click', () => {
                document.getElementById('notification-panel').classList.remove('active');
                alert.action();
            });
            listEl.appendChild(item);
        });
    }

    // ---------- Password Generator & Strength ----------

    setGeneratorMode(mode) {
        this.state.generatorMode = mode === 'passphrase' ? 'passphrase' : 'random';
        document.querySelectorAll('[data-gen-mode]').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-gen-mode') === this.state.generatorMode);
        });
        document.getElementById('random-generator-settings').style.display =
            this.state.generatorMode === 'random' ? 'block' : 'none';
        document.getElementById('passphrase-generator-settings').style.display =
            this.state.generatorMode === 'passphrase' ? 'block' : 'none';
        this.generatePassword(true);
    }

    renderHighlightedPassword(value) {
        const displayEl = document.getElementById('generated-password');
        if (!displayEl) return;
        this.state.currentGeneratedPassword = value;

        displayEl.innerHTML = Array.from(value).map(ch => {
            const safe = this.escapeHTML(ch);
            if (/[0-9]/.test(ch)) return `<span class="char-num">${safe}</span>`;
            if (/[^A-Za-z0-9\s]/.test(ch)) return `<span class="char-sym">${safe}</span>`;
            return `<span class="char-alpha">${safe}</span>`;
        }).join('');
    }

    pushGeneratorHistory(value) {
        if (!value || this.state.vaultLocked) return;
        if (this.state.generatedHistory[0] === value) return;
        this.state.generatedHistory.unshift(value);
        if (this.state.generatedHistory.length > 5) {
            this.state.generatedHistory.length = 5;
        }
        this.renderGeneratorHistory();
    }

    renderGeneratorHistory() {
        const card = document.getElementById('generator-history-card');
        const list = document.getElementById('generator-history-list');
        if (!card || !list) return;

        if (!this.state.generatedHistory.length) {
            card.style.display = 'none';
            list.innerHTML = '';
            return;
        }

        card.style.display = 'block';
        list.innerHTML = '';
        this.state.generatedHistory.forEach(pwd => {
            const row = document.createElement('div');
            row.className = 'gen-history-item';
            row.innerHTML = `
                <code>${this.escapeHTML(pwd)}</code>
                <button type="button" class="copy-btn" title="Copy generated password" aria-label="Copy generated password">
                    <i class="fas fa-copy"></i>
                </button>
            `;
            const copyBtn = row.querySelector('.copy-btn');
            copyBtn.addEventListener('click', () => {
                this.copyToClipboard(pwd, true, copyBtn);
            });
            list.appendChild(row);
        });
    }

    generatePassword(recordHistory = true) {
        if (this.state.generatorMode === 'passphrase') {
            this.generatePassphrase(recordHistory);
            return;
        }

        const length = parseInt(document.getElementById('length-slider').value, 10) || 16;
        const includeUppercase = document.getElementById('include-uppercase').checked;
        const includeLowercase = document.getElementById('include-lowercase').checked;
        const includeNumbers = document.getElementById('include-numbers').checked;
        const includeSymbols = document.getElementById('include-symbols').checked;
        const excludeAmbiguous = document.getElementById('exclude-ambiguous').checked;
        const noRepeating = document.getElementById('no-repeating').checked;

        const pools = [];
        let upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        let lower = 'abcdefghijklmnopqrstuvwxyz';
        let nums = '0123456789';
        const syms = '!@#$%^&*()-_=+';
        const ambiguous = /[Il1O0]/g;

        if (excludeAmbiguous) {
            upper = upper.replace(ambiguous, '');
            lower = lower.replace(ambiguous, '');
            nums = nums.replace(ambiguous, '');
        }

        if (includeUppercase && upper) pools.push(upper);
        if (includeLowercase && lower) pools.push(lower);
        if (includeNumbers && nums) pools.push(nums);
        if (includeSymbols && syms) pools.push(syms);

        if (pools.length === 0) {
            pools.push(lower, nums);
        }

        const fullCharset = pools.join('');
        const chars = [];

        pools.forEach(pool => {
            if (chars.length < length) {
                chars.push(pool[CryptoVault.randomInt(pool.length)]);
            }
        });

        while (chars.length < length) {
            const candidate = fullCharset[CryptoVault.randomInt(fullCharset.length)];
            if (noRepeating && chars.length > 0 && candidate === chars[chars.length - 1] && fullCharset.length > 1) {
                continue;
            }
            chars.push(candidate);
        }

        for (let i = chars.length - 1; i > 0; i--) {
            const j = CryptoVault.randomInt(i + 1);
            [chars[i], chars[j]] = [chars[j], chars[i]];
        }

        if (noRepeating && fullCharset.length > 1) {
            for (let i = 1; i < chars.length; i++) {
                while (chars[i] === chars[i - 1]) {
                    chars[i] = fullCharset[CryptoVault.randomInt(fullCharset.length)];
                }
            }
        }

        const finalPassword = chars.join('');
        this.renderHighlightedPassword(finalPassword);
        if (recordHistory) this.pushGeneratorHistory(finalPassword);
        this.updatePasswordStrength();
    }

    generatePassphrase(recordHistory = true) {
        const wordCount = parseInt(document.getElementById('word-count-slider').value, 10) || 4;
        const separator = document.getElementById('passphrase-separator').value;
        const capitalize = document.getElementById('passphrase-capitalize').checked;
        const includeNumber = document.getElementById('passphrase-include-number').checked;

        const words = [];
        for (let i = 0; i < wordCount; i++) {
            let word = PASSPHRASE_WORDS[CryptoVault.randomInt(PASSPHRASE_WORDS.length)];
            if (capitalize) {
                word = word.charAt(0).toUpperCase() + word.slice(1);
            }
            words.push(word);
        }

        let passphrase = words.join(separator);
        if (includeNumber) {
            passphrase += separator + (10 + CryptoVault.randomInt(90));
        }

        this.renderHighlightedPassword(passphrase);
        if (recordHistory) this.pushGeneratorHistory(passphrase);
        this.updatePasswordStrength();
    }

    generatePasswordForForm(inputId = 'password-value', toggleButtonId = 'toggle-password-visibility', fillId = null, labelId = null) {
        const length = Math.max(12, this.state.settings.defaultLength || 16);
        const pools = [
            'ABCDEFGHJKLMNPQRSTUVWXYZ',
            'abcdefghijkmnopqrstuvwxyz',
            '23456789',
            '!@#$%^&*'
        ];
        const charset = pools.join('');
        const chars = pools.map(p => p[CryptoVault.randomInt(p.length)]);

        while (chars.length < length) {
            chars.push(charset[CryptoVault.randomInt(charset.length)]);
        }
        for (let i = chars.length - 1; i > 0; i--) {
            const j = CryptoVault.randomInt(i + 1);
            [chars[i], chars[j]] = [chars[j], chars[i]];
        }

        const generated = chars.join('');
        const input = document.getElementById(inputId);
        const toggleBtn = document.getElementById(toggleButtonId);
        if (input) {
            input.value = generated;
            input.type = 'text';
        }
        if (toggleBtn) {
            const icon = toggleBtn.querySelector('i');
            if (icon) icon.className = 'fas fa-eye-slash';
        }
        if (fillId && labelId) {
            this.checkPasswordStrength(generated, fillId, labelId);
        }
    }

    analyzePasswordStrength(password) {
        if (!password) {
            return { score: 0, level: 'weak', label: 'Very Weak', entropyBits: 0, crackTime: 'instant', isCommon: false };
        }

        const lower = password.toLowerCase();
        const isCommon = COMMON_WEAK_PASSWORDS.has(lower);

        let poolSize = 0;
        if (/[a-z]/.test(password)) poolSize += 26;
        if (/[A-Z]/.test(password)) poolSize += 26;
        if (/[0-9]/.test(password)) poolSize += 10;
        if (/[^A-Za-z0-9]/.test(password)) poolSize += 32;

        const uniqueChars = new Set(password).size;
        const effectiveLength = Math.min(password.length, uniqueChars * 1.5 + 2);
        const entropyBits = Math.round(effectiveLength * Math.log2(Math.max(poolSize, 2)));

        let score = 0;
        if (password.length >= 8) score += 1;
        if (password.length >= 12) score += 2;
        if (password.length >= 16) score += 2;
        if (/[a-z]/.test(password)) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[^A-Za-z0-9]/.test(password)) score += 2;
        if (uniqueChars < Math.min(5, password.length)) score = Math.max(1, score - 2);
        if (isCommon) score = 1;

        let level = 'weak';
        let label = 'Weak';
        if (score >= 8 && entropyBits >= 60) {
            level = 'strong';
            label = 'Strong';
        } else if (score >= 5 && entropyBits >= 38) {
            level = 'medium';
            label = 'Medium';
        }

        let crackTime = 'seconds';
        if (isCommon || entropyBits < 28) crackTime = 'seconds';
        else if (entropyBits < 40) crackTime = 'hours to days';
        else if (entropyBits < 55) crackTime = 'months to years';
        else if (entropyBits < 75) crackTime = 'centuries';
        else crackTime = 'millennia';

        return { score: Math.min(10, score), level, label, entropyBits, crackTime, isCommon };
    }

    calculatePasswordStrength(password) {
        return this.analyzePasswordStrength(password).score;
    }

    updatePasswordStrength() {
        const password = this.state.currentGeneratedPassword || document.getElementById('generated-password').textContent;
        const analysis = this.analyzePasswordStrength(password);
        const visual = document.getElementById('strength-visual');
        const text = document.getElementById('strength-text');
        const crackTime = document.getElementById('crack-time');
        const entropyBits = document.getElementById('entropy-bits');

        if (!visual || !text || !crackTime) return;

        if (analysis.level === 'strong') {
            visual.className = 'strength-fill strong';
            visual.style.width = '100%';
            text.style.color = 'var(--secondary)';
        } else if (analysis.level === 'medium') {
            visual.className = 'strength-fill medium';
            visual.style.width = '66%';
            text.style.color = 'var(--warning)';
        } else {
            visual.className = 'strength-fill weak';
            visual.style.width = '33%';
            text.style.color = 'var(--danger)';
        }
        text.textContent = analysis.label;
        crackTime.textContent = analysis.crackTime;
        if (entropyBits) entropyBits.textContent = String(analysis.entropyBits);
    }

    // ---------- Clipboard ----------

    flashCopySuccess(buttonEl) {
        if (!buttonEl) return;
        const icon = buttonEl.querySelector('i');
        if (!icon) return;
        if (buttonEl._copyResetTimer) clearTimeout(buttonEl._copyResetTimer);
        if (!buttonEl.dataset.origIcon) {
            buttonEl.dataset.origIcon = icon.className;
        }
        icon.className = 'fas fa-check';
        buttonEl.classList.add('copied');
        buttonEl._copyResetTimer = setTimeout(() => {
            icon.className = buttonEl.dataset.origIcon || 'fas fa-copy';
            buttonEl.classList.remove('copied');
        }, 1400);
    }

    async copyToClipboard(text, isSensitive = false, triggerBtn = null) {
        if (!text) return;
        let copied = false;

        if (navigator.clipboard && navigator.clipboard.writeText) {
            try {
                await navigator.clipboard.writeText(text);
                copied = true;
            } catch (e) {
                copied = false;
            }
        }

        if (!copied) {
            const textarea = document.createElement('textarea');
            textarea.value = text;
            textarea.style.position = 'fixed';
            textarea.style.opacity = '0';
            document.body.appendChild(textarea);
            textarea.select();
            try {
                copied = document.execCommand('copy');
            } catch (e) {
                copied = false;
            }
            document.body.removeChild(textarea);
        }

        if (!copied) {
            this.showNotification('Unable to copy to clipboard', 'error');
            return;
        }

        this.flashCopySuccess(triggerBtn);

        const shouldClear = isSensitive && this.state.settings.clearClipboard !== false;
        this.showNotification(
            shouldClear ? 'Copied! Clipboard will clear in 60s.' : 'Copied to clipboard!',
            'success'
        );

        if (shouldClear) {
            if (this.state.clipboardTimer) clearTimeout(this.state.clipboardTimer);
            this.state.lastCopiedValue = text;
            this.state.clipboardTimer = setTimeout(async () => {
                try {
                    if (navigator.clipboard && navigator.clipboard.writeText) {
                        await navigator.clipboard.writeText('');
                    }
                } catch (e) {
                    // Clipboard write outside focus may be blocked by browser
                }
                this.state.lastCopiedValue = null;
            }, 60000);
        }
    }

    showNotification(message, type = 'success') {
        const notification = document.getElementById('notification');
        if (!notification) return;
        const icon = notification.querySelector('.notification-icon');
        const title = document.getElementById('notification-title');
        const messageEl = document.getElementById('notification-message');

        icon.className = `notification-icon ${type}`;
        icon.innerHTML = `<i class="fas fa-${type === 'success' ? 'check' : type === 'error' ? 'exclamation' : 'info'}"></i>`;

        title.textContent = type === 'success' ? 'Success' : type === 'error' ? 'Error' : 'Info';
        messageEl.textContent = message;
        notification.classList.add('active');
        notification.onclick = () => notification.classList.remove('active');

        if (this.notificationTimer) clearTimeout(this.notificationTimer);
        this.notificationTimer = setTimeout(() => {
            notification.classList.remove('active');
        }, 3200);
    }

    // ---------- Security Center & 2FA ----------

    initSecurityCenter() {
        const autoLockToggle = document.getElementById('auto-lock');
        if (autoLockToggle) {
            autoLockToggle.addEventListener('change', (e) => {
                this.state.settings.autoLock = e.target.checked;
                this.saveVault();
                this.updateSecurityStatus();
                if (e.target.checked) {
                    this.startAutoLockTimer();
                    this.showNotification('Auto-lock enabled', 'success');
                } else {
                    if (this.state.autoLockTimer) {
                        clearTimeout(this.state.autoLockTimer);
                        this.state.autoLockTimer = null;
                    }
                    this.showNotification('Auto-lock disabled', 'info');
                }
            });
        }

        const breachAlertsToggle = document.getElementById('breach-alerts');
        if (breachAlertsToggle) {
            breachAlertsToggle.addEventListener('change', (e) => {
                this.state.settings.breachAlerts = e.target.checked;
                this.saveVault();
                this.updateSecurityStatus();
                this.updateDashboard();
                this.showNotification(`Breach alerts ${e.target.checked ? 'enabled' : 'disabled'}`, 'success');
            });
        }

        const changeMasterBtn = document.getElementById('change-master-btn');
        if (changeMasterBtn) {
            changeMasterBtn.addEventListener('click', () => this.showChangePasswordModal());
        }

        const toggle2FABtn = document.getElementById('toggle-2fa-btn');
        if (toggle2FABtn) {
            toggle2FABtn.addEventListener('click', () => {
                if (this.state.settings.twoFactorEnabled) {
                    this.disable2FA();
                } else {
                    this.showEnable2FAModal();
                }
            });
        }

        const healthCheckBtn = document.getElementById('health-check-btn');
        if (healthCheckBtn) {
            healthCheckBtn.addEventListener('click', () => this.runPasswordHealthCheck());
        }

        const heroScanBtn = document.getElementById('security-hero-scan-btn');
        if (heroScanBtn) {
            heroScanBtn.addEventListener('click', () => this.runPasswordHealthCheck());
        }

        const exportBackupBtn = document.getElementById('export-backup-btn');
        if (exportBackupBtn) {
            exportBackupBtn.addEventListener('click', () => this.openExportModal());
        }

        this.updateSecurityCenterDisplay();
    }

    updateSecurityCenterDisplay() {
        const autoLockToggle = document.getElementById('auto-lock');
        const breachAlertsToggle = document.getElementById('breach-alerts');
        if (autoLockToggle) autoLockToggle.checked = this.state.settings.autoLock !== false;
        if (breachAlertsToggle) breachAlertsToggle.checked = this.state.settings.breachAlerts !== false;
        this.updateSecurityStatus();
        this.refreshSecurityReport();
    }

    updateSecurityStatus() {
        const masterStatus = document.getElementById('master-password-status');
        if (masterStatus && this.state.currentUser) {
            const changedAt = this.state.currentUser.lastPasswordChange || this.state.currentUser.createdAt;
            if (changedAt) {
                const days = Math.max(0, Math.floor((Date.now() - new Date(changedAt).getTime()) / 86400000));
                masterStatus.textContent = days === 0 ? 'Last changed: Today' : `Last changed: ${days} day${days === 1 ? '' : 's'} ago`;
                masterStatus.className = `status ${days > 180 ? 'off' : 'on'}`;
            }
        }

        const autoLockStatus = document.getElementById('auto-lock-status');
        if (autoLockStatus) {
            const time = this.state.settings.autoLockTime || 5;
            const enabled = this.state.settings.autoLock !== false;
            autoLockStatus.textContent = enabled ? `Enabled (${time} minute${time === 1 ? '' : 's'})` : 'Disabled';
            autoLockStatus.className = `status ${enabled ? 'on' : 'off'}`;
        }

        const breachStatus = document.getElementById('breach-alerts-status');
        if (breachStatus) {
            const enabled = this.state.settings.breachAlerts !== false;
            breachStatus.textContent = enabled ? 'Enabled' : 'Disabled';
            breachStatus.className = `status ${enabled ? 'on' : 'off'}`;
        }

        const twoFactorStatus = document.getElementById('two-factor-status');
        const twoFactorButton = document.getElementById('toggle-2fa-btn');
        if (twoFactorStatus && twoFactorButton) {
            const isEnabled = this.state.settings.twoFactorEnabled === true;
            twoFactorStatus.textContent = isEnabled ? 'Enabled' : 'Not enabled';
            twoFactorStatus.className = `status ${isEnabled ? 'on' : 'off'}`;
            twoFactorButton.textContent = isEnabled ? 'Disable' : 'Enable';
            twoFactorButton.className = isEnabled ? 'btn btn-danger btn-sm' : 'btn btn-primary btn-sm';
        }

        const healthCheckStatus = document.getElementById('health-check-status');
        if (healthCheckStatus) {
            const lastScan = localStorage.getItem('securepass_last_health_check');
            if (lastScan) {
                const scanDate = new Date(lastScan);
                const isToday = scanDate.toDateString() === new Date().toDateString();
                healthCheckStatus.textContent = isToday ? 'Last scan: Today' : `Last scan: ${scanDate.toLocaleDateString()}`;
            } else {
                healthCheckStatus.textContent = 'Last scan: Never';
            }
            healthCheckStatus.className = 'status on';
        }

        const backupStatus = document.getElementById('backup-status');
        if (backupStatus) {
            if (this.state.settings.lastBackup) {
                const bDate = new Date(this.state.settings.lastBackup);
                const isToday = bDate.toDateString() === new Date().toDateString();
                backupStatus.textContent = isToday ? 'Last backup: Today' : `Last backup: ${bDate.toLocaleDateString()}`;
                backupStatus.className = 'status on';
            } else {
                backupStatus.textContent = 'Last backup: Never';
                backupStatus.className = 'status';
            }
        }
    }

    showChangePasswordModal() {
        const modal = document.createElement('div');
        modal.className = 'modal dynamic-modal active';
        modal.innerHTML = `
            <div class="modal-content">
                <div class="modal-header">
                    <h2>Change Master Password</h2>
                    <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                </div>
                <div class="modal-body">
                    <div class="form-group">
                        <label for="current-password">Current Password</label>
                        <input type="password" id="current-password" required>
                    </div>
                    <div class="form-group">
                        <label for="new-password">New Password</label>
                        <input type="password" id="new-password" required>
                    </div>
                    <div class="form-group">
                        <label for="confirm-new-password">Confirm New Password</label>
                        <input type="password" id="confirm-new-password" required>
                    </div>
                    <div class="form-group" style="margin-bottom: 0;">
                        <div class="password-strength-box">
                            <div class="strength-meter">
                                <div class="strength-fill" id="new-password-strength-fill"></div>
                            </div>
                            <div class="strength-label" id="new-password-strength-label">Password strength</div>
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary close-modal">Cancel</button>
                    <button type="button" class="btn btn-primary" id="change-password-confirm">Change Password</button>
                </div>
            </div>
        `;

        document.body.appendChild(modal);

        modal.querySelectorAll('.close-modal').forEach(btn => {
            btn.addEventListener('click', () => modal.remove());
        });
        modal.addEventListener('click', (e) => {
            if (e.target === modal) modal.remove();
        });

        modal.querySelector('#new-password').addEventListener('input', (e) => {
            this.checkPasswordStrength(e.target.value, 'new-password-strength-fill', 'new-password-strength-label');
        });

        modal.querySelector('#change-password-confirm').addEventListener('click', () => {
            this.changeMasterPassword(modal);
        });
    }

    async changeMasterPassword(modal) {
        const currentPassword = modal.querySelector('#current-password').value;
        const newPassword = modal.querySelector('#new-password').value;
        const confirmPassword = modal.querySelector('#confirm-new-password').value;

        if (!CryptoVault.constantTimeEqual(currentPassword, this.state.masterKey || '')) {
            this.showNotification('Current password is incorrect', 'error');
            return;
        }

        if (newPassword !== confirmPassword) {
            this.showNotification('New passwords do not match', 'error');
            return;
        }

        if (newPassword.length < 8) {
            this.showNotification('New password must be at least 8 characters long', 'error');
            return;
        }

        try {
            const auth = await CryptoVault.deriveAuthHash(newPassword);
            const userData = JSON.parse(localStorage.getItem('securepass_user'));
            userData.auth = auth;
            delete userData.passwordHash;
            userData.isDemo = false;
            userData.lastPasswordChange = new Date().toISOString();

            this.state.masterKey = newPassword;
            this.state.currentUser = userData;
            localStorage.setItem('securepass_user', JSON.stringify(userData));

            await this.saveVault();
            modal.remove();
            this.showNotification('Master password changed & vault re-encrypted', 'success');
            this.updateSecurityStatus();
        } catch (err) {
            this.showNotification('Failed to update master password', 'error');
        }
    }

    generateTOTPSecret() {
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        let secret = '';
        for (let i = 0; i < 32; i++) {
            secret += chars.charAt(CryptoVault.randomInt(chars.length));
        }
        return secret;
    }

    generateRecoveryCodes(count = 8) {
        const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
        const codes = [];
        for (let i = 0; i < count; i++) {
            let code = '';
            for (let j = 0; j < 8; j++) {
                if (j === 4) code += '-';
                code += chars.charAt(CryptoVault.randomInt(chars.length));
            }
            codes.push(code);
        }
        return codes;
    }

    showEnable2FAModal() {
        const secret = this.generateTOTPSecret();
        const issuer = 'AzzuPass';
        const accountName = this.state.currentUser ? this.state.currentUser.email : 'user';
        const totpUri = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;

        const modal = document.createElement('div');
        modal.className = 'modal dynamic-modal active';
        modal.innerHTML = `
            <div class="modal-content">
                <div class="modal-header">
                    <h2>Enable Two-Factor Authentication</h2>
                    <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                </div>
                <div class="modal-body">
                    <p style="font-size: 13.5px; color: var(--gray);">Scan the QR code below with Google Authenticator, Authy, 1Password, or any RFC 6238 authenticator app.</p>
                    <div style="text-align: center; margin: 18px 0;">
                        <div id="qrcode-container" style="display: inline-block; background-color: white; padding: 12px; border-radius: 12px;"></div>
                        <div style="margin-top: 12px; font-size: 12px; color: var(--gray); word-break: break-all;">
                            <strong>Manual entry key:</strong> <code>${this.escapeHTML(secret)}</code>
                        </div>
                    </div>
                    <div class="form-group" style="margin-bottom: 0;">
                        <label for="verification-code">Enter 6-digit Verification Code</label>
                        <input type="text" id="verification-code" inputmode="numeric" placeholder="000000" maxlength="6" style="text-align: center; font-size: 20px; letter-spacing: 4px; font-family: var(--font-mono);">
                    </div>
                    <input type="hidden" id="totp-secret" value="${this.escapeHTML(secret)}">
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary close-modal">Cancel</button>
                    <button type="button" class="btn btn-primary" id="enable-2fa-confirm">Verify &amp; Enable 2FA</button>
                </div>
            </div>
        `;

        document.body.appendChild(modal);

        setTimeout(() => {
            const qrContainer = modal.querySelector('#qrcode-container');
            if (qrContainer && typeof QRCode !== 'undefined') {
                try {
                    new QRCode(qrContainer, {
                        text: totpUri,
                        width: 150,
                        height: 150,
                        colorDark: '#000000',
                        colorLight: '#ffffff',
                        correctLevel: QRCode.CorrectLevel.M
                    });
                } catch (error) {
                    qrContainer.innerHTML = '<p style="color: var(--danger); padding: 12px;">QR generation failed. Use manual key below.</p>';
                }
            }
        }, 50);

        modal.querySelectorAll('.close-modal').forEach(btn => {
            btn.addEventListener('click', () => modal.remove());
        });
        modal.addEventListener('click', (e) => {
            if (e.target === modal) modal.remove();
        });
        modal.querySelector('#enable-2fa-confirm').addEventListener('click', () => {
            this.enable2FA(modal);
        });
        const codeInput = modal.querySelector('#verification-code');
        if (codeInput) {
            codeInput.focus();
            codeInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    this.enable2FA(modal);
                }
            });
        }
    }

    async verifyTOTPCode(secret, code) {
        if (typeof SecureTOTP === 'undefined') return false;
        return SecureTOTP.verifyOtp(secret, code, 1, 30, 6);
    }

    async enable2FA(modal) {
        const code = modal.querySelector('#verification-code').value.trim();
        const secret = modal.querySelector('#totp-secret').value;

        if (!/^\d{6}$/.test(code)) {
            this.showNotification('Please enter a valid 6-digit code', 'error');
            return;
        }

        const isValid = await this.verifyTOTPCode(secret, code);
        if (!isValid) {
            this.showNotification('Invalid verification code. Check your authenticator clock and try again.', 'error');
            return;
        }

        const recoveryCodes = this.generateRecoveryCodes(8);
        this.state.settings.twoFactorEnabled = true;
        this.state.settings.twoFactorSecret = secret;
        this.state.settings.twoFactorSetupDate = new Date().toISOString();
        this.state.settings.twoFactorBackupCodes = recoveryCodes;

        await this.saveVault();
        modal.remove();

        this.updateSecurityStatus();
        this.updateDashboard();
        this.showRecoveryCodesModal(recoveryCodes);
        this.showNotification('Two-factor authentication enabled!', 'success');
    }

    showRecoveryCodesModal(codes) {
        const modal = document.createElement('div');
        modal.className = 'modal dynamic-modal active';
        modal.innerHTML = `
            <div class="modal-content">
                <div class="modal-header">
                    <h2>Save Your 2FA Recovery Codes</h2>
                    <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                </div>
                <div class="modal-body">
                    <p style="font-size: 13.5px; color: var(--gray);">Store these single-use recovery codes safely. If you lose access to your authenticator app, you can enter one of these codes to unlock your vault.</p>
                    <div class="recovery-codes-grid">
                        ${codes.map(c => `<div class="recovery-code-item">${this.escapeHTML(c)}</div>`).join('')}
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" id="copy-recovery-codes"><i class="fas fa-copy"></i> Copy Codes</button>
                    <button type="button" class="btn btn-primary close-modal">Done</button>
                </div>
            </div>
        `;
        document.body.appendChild(modal);

        const copyBtn = modal.querySelector('#copy-recovery-codes');
        copyBtn.addEventListener('click', () => {
            this.copyToClipboard(codes.join('\n'), true, copyBtn);
        });
        modal.querySelectorAll('.close-modal').forEach(btn => {
            btn.addEventListener('click', () => modal.remove());
        });
    }

    async disable2FA() {
        const confirmed = await this.showConfirmModal({
            title: 'Disable Two-Factor Authentication',
            message: 'Are you sure you want to disable 2FA protection for your vault?',
            confirmText: 'Disable 2FA',
            danger: true
        });
        if (!confirmed) return;

        this.state.settings.twoFactorEnabled = false;
        delete this.state.settings.twoFactorSecret;
        delete this.state.settings.twoFactorSetupDate;
        delete this.state.settings.twoFactorBackupCodes;

        await this.saveVault();
        this.updateSecurityStatus();
        this.updateDashboard();
        this.showNotification('Two-factor authentication disabled', 'info');
    }

    prompt2FAForLogin(vaultData, callback) {
        const modal = document.createElement('div');
        modal.className = 'modal dynamic-modal active';
        modal.innerHTML = `
            <div class="modal-content">
                <div class="modal-header">
                    <h2>Two-Factor Authentication</h2>
                    <button type="button" class="close-modal" aria-label="Close modal">&times;</button>
                </div>
                <div class="modal-body">
                    <p style="font-size: 13.5px; color: var(--gray);">Enter the 6-digit code from your authenticator app or a recovery code (XXXX-XXXX).</p>
                    <div class="form-group" style="margin-top: 14px; margin-bottom: 0;">
                        <label for="login-2fa-code">Verification / Recovery Code</label>
                        <input type="text" id="login-2fa-code" placeholder="000000 or XXXX-XXXX" maxlength="12" style="text-align: center; font-size: 18px; letter-spacing: 2px; font-family: var(--font-mono);">
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary close-modal">Cancel</button>
                    <button type="button" class="btn btn-primary" id="verify-2fa-login">Verify</button>
                </div>
            </div>
        `;

        document.body.appendChild(modal);
        const input = modal.querySelector('#login-2fa-code');
        input.focus();

        const submitVerify = async () => {
            const rawCode = input.value.trim();
            const secret = vaultData.settings.twoFactorSecret;

            if (/^\d{6}$/.test(rawCode)) {
                const isValid = await this.verifyTOTPCode(secret, rawCode);
                if (isValid) {
                    modal.remove();
                    callback(true, false);
                    return;
                }
            } else {
                const normalized = rawCode.toUpperCase();
                const backupCodes = vaultData.settings.twoFactorBackupCodes || [];
                const idx = backupCodes.indexOf(normalized);
                if (idx !== -1) {
                    backupCodes.splice(idx, 1);
                    vaultData.settings.twoFactorBackupCodes = backupCodes;
                    modal.remove();
                    this.showNotification('Recovery code accepted (1 use consumed)', 'info');
                    callback(true, true);
                    return;
                }
            }
            this.showNotification('Invalid verification or recovery code', 'error');
        };

        modal.querySelector('#verify-2fa-login').addEventListener('click', submitVerify);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                submitVerify();
            }
        });
        modal.querySelectorAll('.close-modal').forEach(btn => {
            btn.addEventListener('click', () => {
                modal.remove();
                callback(false, false);
            });
        });
    }

    // ---------- Password Health & Breach Checking ----------

    runLocalBreachScan() {
        this.state.breachedIds.clear();
        if (this.state.settings.breachCheck === false) return;
        this.state.passwords.forEach(p => {
            if (p.password && COMMON_WEAK_PASSWORDS.has(p.password.toLowerCase())) {
                this.state.breachedIds.add(p.id);
            }
        });
    }

    async checkSinglePasswordBreach(entry) {
        if (!entry || !entry.password || this.state.settings.breachCheck === false) return;
        if (COMMON_WEAK_PASSWORDS.has(entry.password.toLowerCase())) {
            this.state.breachedIds.add(entry.id);
            this.refreshSecurityReport();
            this.updateDashboard();
            this.renderFilteredVault();
            return;
        }

        if (!navigator.onLine || !CryptoVault.isSupported()) return;

        try {
            const sha1 = await CryptoVault.sha1Hex(entry.password);
            const prefix = sha1.slice(0, 5);
            const suffix = sha1.slice(5);
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 3000);
            const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
                signal: controller.signal
            });
            clearTimeout(timer);
            if (!resp.ok) return;
            const body = await resp.text();
            const found = body.split('\n').some(line => line.trim().startsWith(suffix + ':'));
            if (found) {
                this.state.breachedIds.add(entry.id);
                this.refreshSecurityReport();
                this.updateDashboard();
                this.renderFilteredVault();
                if (this.state.settings.breachAlerts !== false) {
                    this.showNotification(`Warning: Password for "${entry.title}" appeared in a known breach!`, 'error');
                }
            }
        } catch (e) {
            // Offline or blocked; local check already ran
        }
    }

    async runPasswordHealthCheck() {
        this.runLocalBreachScan();

        if (this.state.settings.breachCheck !== false && navigator.onLine && CryptoVault.isSupported()) {
            await Promise.allSettled(
                this.state.passwords.slice(0, 25).map(entry => this.checkSinglePasswordBreach(entry))
            );
        }

        localStorage.setItem('securepass_last_health_check', new Date().toISOString());
        this.refreshSecurityReport();
        this.updateSecurityStatus();
        this.updateDashboard();
        this.renderFilteredVault();
        this.showNotification('Password health check completed', 'success');
    }

    refreshSecurityReport() {
        const reportContainer = document.getElementById('security-report');
        if (!reportContainer) return;

        const { healthScore, weak, reused, old, breached } = this.computeHealthScore();
        const dotClass = healthScore >= 8 ? 'strong' : healthScore >= 5 ? 'medium' : 'weak';

        reportContainer.innerHTML = `
            <div class="password-item">
                <div class="password-icon">${healthScore}</div>
                <div class="password-details">
                    <h4>Password Health Score</h4>
                    <p>Your overall vault security is ${healthScore >= 8 ? 'strong' : healthScore >= 5 ? 'fair' : 'at risk'}.</p>
                </div>
                <div class="password-strength">
                    <div class="strength-dot ${dotClass}"></div>
                    <div class="strength-dot ${dotClass}"></div>
                    <div class="strength-dot ${healthScore >= 5 ? dotClass : ''}"></div>
                    <div class="strength-dot ${healthScore >= 8 ? dotClass : ''}"></div>
                </div>
            </div>
            <div class="password-item" data-jump="weak">
                <div class="password-icon ${weak > 0 ? 'alert-warning' : 'alert-success'}">${weak}</div>
                <div class="password-details">
                    <h4>Weak Passwords</h4>
                    <p>${weak} password${weak === 1 ? ' needs' : 's need'} to be strengthened.</p>
                </div>
            </div>
            <div class="password-item" data-jump="reused">
                <div class="password-icon ${reused > 0 ? 'alert-warning' : 'alert-success'}">${reused}</div>
                <div class="password-details">
                    <h4>Reused Passwords</h4>
                    <p>${reused} entr${reused === 1 ? 'y shares' : 'ies share'} a password with another site.</p>
                </div>
            </div>
            <div class="password-item" data-jump="old">
                <div class="password-icon ${old > 0 ? 'alert-warning' : 'alert-success'}">${old}</div>
                <div class="password-details">
                    <h4>Old Passwords</h4>
                    <p>${old} password${old === 1 ? ' has' : 's have'} not been updated in over 6 months.</p>
                </div>
            </div>
            <div class="password-item" data-jump="breached">
                <div class="password-icon ${breached > 0 ? 'alert-danger' : 'alert-success'}">${breached}</div>
                <div class="password-details">
                    <h4>Compromised / Breached</h4>
                    <p>${breached} password${breached === 1 ? ' was' : 's were'} flagged in breach checks.</p>
                </div>
            </div>
        `;

        reportContainer.querySelectorAll('[data-jump]').forEach(row => {
            row.addEventListener('click', () => {
                const filter = row.getAttribute('data-jump');
                this.switchPage('vault');
                this.filterPasswords(filter);
            });
        });
    }

    // ---------- Export, Import & Account Deletion ----------

    openExportModal() {
        document.getElementById('export-modal').classList.add('active');
    }

    downloadFile(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    async markBackupCompleted() {
        this.state.settings.lastBackup = new Date().toISOString();
        await this.saveVault();
        this.updateSecurityStatus();
    }

    async exportEncryptedVault() {
        if (this.state.vaultLocked || !this.state.masterKey) return;
        const payload = {
            exportDate: new Date().toISOString(),
            user: this.state.currentUser ? this.state.currentUser.name : 'User',
            passwords: this.state.passwords,
            cards: this.state.cards,
            notes: this.state.notes,
            settings: this.state.settings
        };
        const encryptedStr = await CryptoVault.encrypt(JSON.stringify(payload), this.state.masterKey);
        const wrapper = {
            format: 'securepass-encrypted-backup',
            version: 2,
            exportedAt: new Date().toISOString(),
            payload: JSON.parse(encryptedStr)
        };
        const dateTag = new Date().toISOString().split('T')[0];
        this.downloadFile(JSON.stringify(wrapper, null, 2), `azzupass_backup_${dateTag}.securepass.json`, 'application/json');
        this.logAudit('Exported encrypted backup', false);
        await this.markBackupCompleted();
        this.showNotification('Encrypted vault backup exported', 'success');
    }

    async exportPlainJSON() {
        const exportData = {
            exportDate: new Date().toISOString(),
            user: this.state.currentUser ? this.state.currentUser.name : 'User',
            passwords: this.state.passwords.map(p => ({
                id: p.id,
                title: p.title,
                url: p.url,
                username: p.username,
                password: p.password,
                category: p.category,
                totpSecret: p.totpSecret || '',
                notes: p.notes,
                favorite: Boolean(p.favorite),
                createdAt: p.createdAt,
                updatedAt: p.updatedAt
            })),
            cards: this.state.cards,
            notes: this.state.notes,
            settings: this.state.settings
        };
        const dateTag = new Date().toISOString().split('T')[0];
        this.downloadFile(JSON.stringify(exportData, null, 2), `azzupass_backup_${dateTag}.json`, 'application/json');
        this.logAudit('Exported JSON backup', false);
        await this.markBackupCompleted();
        this.showNotification('Plain JSON backup exported', 'success');
    }

    escapeCsvCell(val) {
        const str = String(val === null || val === undefined ? '' : val);
        return `"${str.replace(/"/g, '""')}"`;
    }

    async exportCSV() {
        const headers = ['title', 'url', 'username', 'password', 'category', 'notes', 'favorite'];
        const rows = [headers.join(',')];
        this.state.passwords.forEach(p => {
            rows.push([
                this.escapeCsvCell(p.title),
                this.escapeCsvCell(p.url || ''),
                this.escapeCsvCell(p.username),
                this.escapeCsvCell(p.password),
                this.escapeCsvCell(p.category || 'Personal'),
                this.escapeCsvCell(p.notes || ''),
                this.escapeCsvCell(p.favorite ? 'true' : 'false')
            ].join(','));
        });
        const dateTag = new Date().toISOString().split('T')[0];
        this.downloadFile(rows.join('\r\n'), `azzupass_backup_${dateTag}.csv`, 'text/csv;charset=utf-8');
        await this.markBackupCompleted();
        this.showNotification('CSV backup exported', 'success');
    }

    parseCSV(text) {
        const rows = [];
        let row = [];
        let cell = '';
        let inQuotes = false;

        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            const next = text[i + 1];
            if (inQuotes) {
                if (ch === '"' && next === '"') {
                    cell += '"';
                    i++;
                } else if (ch === '"') {
                    inQuotes = false;
                } else {
                    cell += ch;
                }
            } else {
                if (ch === '"') {
                    inQuotes = true;
                } else if (ch === ',') {
                    row.push(cell);
                    cell = '';
                } else if (ch === '\r' && next === '\n') {
                    row.push(cell);
                    rows.push(row);
                    row = [];
                    cell = '';
                    i++;
                } else if (ch === '\n' || ch === '\r') {
                    row.push(cell);
                    rows.push(row);
                    row = [];
                    cell = '';
                } else {
                    cell += ch;
                }
            }
        }
        if (cell.length > 0 || row.length > 0) {
            row.push(cell);
            rows.push(row);
        }
        if (rows.length < 2) return [];

        const headers = rows[0].map(h => h.trim().toLowerCase());
        const idx = (names) => headers.findIndex(h => names.includes(h));
        const titleIdx = idx(['title', 'name', 'service', 'site']);
        const urlIdx = idx(['url', 'website', 'login_uri']);
        const userIdx = idx(['username', 'user', 'email', 'login_username']);
        const passIdx = idx(['password', 'pass', 'login_password']);
        const catIdx = idx(['category', 'folder', 'group']);
        const notesIdx = idx(['notes', 'note', 'extra']);

        return rows.slice(1)
            .filter(r => r.some(c => c.trim() !== ''))
            .map(r => ({
                title: (titleIdx >= 0 ? r[titleIdx] : '') || (urlIdx >= 0 ? r[urlIdx] : 'Imported Entry'),
                url: urlIdx >= 0 ? r[urlIdx] : '',
                username: userIdx >= 0 ? r[userIdx] : '',
                password: passIdx >= 0 ? r[passIdx] : '',
                category: (catIdx >= 0 && r[catIdx]) ? r[catIdx] : 'Personal',
                notes: notesIdx >= 0 ? r[notesIdx] : ''
            }));
    }

    importVaultData() {
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = '.json,.csv';

        input.addEventListener('change', (e) => {
            const file = e.target.files[0];
            if (!file) return;

            const reader = new FileReader();
            reader.onload = async (event) => {
                try {
                    const content = String(event.target.result || '');
                    let importedPasswords = [];
                    let importedCards = [];
                    let importedNotes = [];
                    let importedSettings = null;

                    if (file.name.toLowerCase().endsWith('.csv')) {
                        importedPasswords = this.parseCSV(content);
                    } else {
                        const parsed = JSON.parse(content);
                        if (parsed && parsed.format === 'securepass-encrypted-backup' && parsed.payload) {
                            const payloadStr = JSON.stringify(parsed.payload);
                            let decryptedObj = null;
                            try {
                                const res = await CryptoVault.decrypt(payloadStr, this.state.masterKey);
                                decryptedObj = JSON.parse(res.data);
                            } catch (err) {
                                const backupPass = await this.showPromptModal({
                                    title: 'Decrypt Encrypted Backup',
                                    message: 'This backup uses a different master password. Enter the password used when the backup was created.'
                                });
                                if (!backupPass) return;
                                const res = await CryptoVault.decrypt(payloadStr, backupPass);
                                decryptedObj = JSON.parse(res.data);
                            }
                            importedPasswords = decryptedObj.passwords || [];
                            importedCards = Array.isArray(decryptedObj.cards) ? decryptedObj.cards : [];
                            importedNotes = Array.isArray(decryptedObj.notes) ? decryptedObj.notes : [];
                            importedSettings = decryptedObj.settings || null;
                        } else if (parsed && Array.isArray(parsed.passwords)) {
                            importedPasswords = parsed.passwords;
                            importedCards = Array.isArray(parsed.cards) ? parsed.cards : [];
                            importedNotes = Array.isArray(parsed.notes) ? parsed.notes : [];
                            importedSettings = parsed.settings || null;
                        } else {
                            this.showNotification('Invalid import file format', 'error');
                            return;
                        }
                    }

                    const totalItems = importedPasswords.length + importedCards.length + importedNotes.length;
                    if (totalItems === 0) {
                        this.showNotification('No valid items found in file', 'error');
                        return;
                    }

                    const confirmed = await this.showConfirmModal({
                        title: 'Import Vault Data',
                        message: `Import ${importedPasswords.length} password(s)${importedCards.length ? `, ${importedCards.length} card(s)` : ''}${importedNotes.length ? `, ${importedNotes.length} note(s)` : ''}? This will merge them into your existing vault.`,
                        confirmText: `Import ${totalItems}`
                    });
                    if (!confirmed) return;

                    const existingIds = new Set(this.state.passwords.map(p => p.id));
                    let importedCount = 0;

                    importedPasswords.forEach((password, idx) => {
                        const rawId = password.id;
                        const hasValidRawId = rawId !== undefined && rawId !== null && String(rawId).trim() !== '' && String(rawId) !== 'undefined' && String(rawId) !== 'null';
                        let newId = hasValidRawId ? String(rawId) : `imp_${Date.now()}_${idx}_${CryptoVault.randomInt(10000)}`;
                        let counter = 1;
                        while (existingIds.has(newId)) {
                            newId = `${hasValidRawId ? String(rawId) : 'imp'}_${counter++}`;
                        }

                        const rawPass = String(password.password || '');
                        const safeUrl = password.url
                            ? this.sanitizeUrl(password.url.includes('://') ? password.url : `https://${password.url}`)
                            : '';

                        const importedPassword = {
                            id: newId,
                            title: String(password.title || 'Imported Entry'),
                            url: safeUrl,
                            username: String(password.username || ''),
                            category: String(password.category || 'Personal'),
                            password: rawPass,
                            totpSecret: this.normalizeTotpSecret(password.totpSecret || '') || '',
                            notes: String(password.notes || ''),
                            favorite: Boolean(password.favorite),
                            strength: this.calculatePasswordStrength(rawPass),
                            createdAt: password.createdAt || new Date().toISOString(),
                            updatedAt: new Date().toISOString()
                        };

                        this.state.passwords.push(importedPassword);
                        existingIds.add(newId);
                        importedCount++;
                    });

                    if (importedCards.length) {
                        const existingCardIds = new Set(this.state.cards.map(c => c.id));
                        importedCards.forEach((c, idx) => {
                            const cid = c.id && !existingCardIds.has(c.id) ? String(c.id) : `card_imp_${Date.now()}_${idx}`;
                            existingCardIds.add(cid);
                            this.state.cards.push({ ...c, id: cid });
                        });
                    }

                    if (importedNotes.length) {
                        const existingNoteIds = new Set(this.state.notes.map(n => n.id));
                        importedNotes.forEach((n, idx) => {
                            const nid = n.id && !existingNoteIds.has(n.id) ? String(n.id) : `note_imp_${Date.now()}_${idx}`;
                            existingNoteIds.add(nid);
                            this.state.notes.push({ ...n, id: nid });
                        });
                    }

                    if (importedSettings && typeof importedSettings === 'object') {
                        this.state.settings = { ...this.state.settings, ...importedSettings };
                    }

                    this.logAudit(`Imported ${importedCount} password(s)`, false);
                    await this.saveVault();
                    this.loadPasswords();
                    this.updateDashboard();
                    this.refreshSecurityReport();
                    this.updateSidebarBadges();
                    this.showNotification(`Successfully imported ${importedCount + importedCards.length + importedNotes.length} vault items`, 'success');
                } catch (error) {
                    console.error('Import failed:', error);
                    this.showNotification('Failed to import data. Verify file format or password.', 'error');
                }
            };
            reader.readAsText(file);
        });

        input.click();
    }

    async deleteAccount() {
        const step1 = await this.showConfirmModal({
            title: 'Delete Account & Vault?',
            message: 'Are you sure you want to delete your account? This action cannot be undone.',
            confirmText: 'Continue',
            danger: true
        });
        if (!step1) return;

        const step2 = await this.showConfirmModal({
            title: 'Final Confirmation',
            message: 'This will permanently erase all your encrypted passwords, 2FA settings, and local vault data.',
            confirmText: 'Erase Everything',
            danger: true
        });
        if (!step2) return;

        localStorage.removeItem('securepass_user');
        localStorage.removeItem('securepass_vault');
        localStorage.removeItem('securepass_last_health_check');
        localStorage.setItem('securepass_demo_initialized', 'true');

        this.clearSensitiveMemory();
        this.state.isLoggedIn = false;
        this.state.currentUser = null;

        if (this.state.autoLockTimer) {
            clearTimeout(this.state.autoLockTimer);
            this.state.autoLockTimer = null;
        }

        this.closeAllModals();
        this.showRegisterScreen();
        this.showNotification('Account and vault deleted permanently', 'success');
    }

    // ---------- Theme & Settings UI ----------

    initTheme() {
        const savedTheme = this.state.settings.theme || localStorage.getItem('securepass_theme') || 'dark';
        this.applyTheme(savedTheme);

        const themeSelect = document.getElementById('theme-select');
        if (themeSelect) {
            themeSelect.value = savedTheme;
            themeSelect.addEventListener('change', (e) => {
                this.changeTheme(e.target.value);
            });
        }

        if (this.mediaQuery && this.mediaQuery.addEventListener) {
            this.mediaQuery.addEventListener('change', () => {
                const activeTheme = this.state.settings.theme || localStorage.getItem('securepass_theme') || 'dark';
                if (activeTheme === 'auto') {
                    this.applyTheme('auto');
                }
            });
        }
    }

    applyTheme(theme) {
        const body = document.body;
        body.classList.remove('light-theme');

        let isLight = false;
        if (theme === 'light') {
            isLight = true;
        } else if (theme === 'auto') {
            const prefersDark = this.mediaQuery ? this.mediaQuery.matches : true;
            if (!prefersDark) isLight = true;
        }

        if (isLight) {
            body.classList.add('light-theme');
        }

        const quickBtn = document.getElementById('quick-theme-btn');
        if (quickBtn) {
            const icon = quickBtn.querySelector('i');
            if (icon) {
                icon.className = isLight ? 'fas fa-moon' : 'fas fa-sun';
            }
        }
    }

    changeTheme(newTheme) {
        localStorage.setItem('securepass_theme', newTheme);
        if (this.state.isLoggedIn && !this.state.vaultLocked) {
            this.state.settings.theme = newTheme;
            this.saveVault();
        }
        this.applyTheme(newTheme);
        this.showNotification(`Theme changed to ${newTheme}`, 'success');
    }

    loadSettingsIntoUI() {
        const themeSelect = document.getElementById('theme-select');
        if (themeSelect) {
            themeSelect.value = this.state.settings.theme || 'dark';
        }

        const defaultLengthSlider = document.getElementById('default-length');
        const defaultLengthValue = document.getElementById('default-length-value');
        const savedLength = this.state.settings.defaultLength || 16;
        if (defaultLengthSlider && defaultLengthValue) {
            defaultLengthSlider.value = savedLength;
            defaultLengthValue.textContent = savedLength;
        }
        const genSlider = document.getElementById('length-slider');
        const genValue = document.getElementById('length-value');
        if (genSlider && genValue) {
            genSlider.value = savedLength;
            genValue.textContent = savedLength;
            this.generatePassword(false);
        }

        const lockTimerSlider = document.getElementById('lock-timer');
        const lockTimerValue = document.getElementById('lock-timer-value');
        if (lockTimerSlider && lockTimerValue) {
            const savedTime = this.state.settings.autoLockTime || 5;
            lockTimerSlider.value = savedTime;
            lockTimerValue.textContent = savedTime;
        }

        const clearCb = document.getElementById('clear-clipboard');
        if (clearCb) clearCb.checked = this.state.settings.clearClipboard !== false;

        const autofillCb = document.getElementById('autofill');
        if (autofillCb) autofillCb.checked = this.state.settings.autofill !== false;

        const breachCb = document.getElementById('breach-check');
        if (breachCb) breachCb.checked = this.state.settings.breachCheck !== false;

        const analyticsCb = document.getElementById('analytics');
        if (analyticsCb) analyticsCb.checked = this.state.settings.analytics === true;
    }

    showLegalModal(type) {
        const modal = document.getElementById('legal-modal');
        const title = document.getElementById('legal-modal-title');
        const body = document.getElementById('legal-modal-body');
        if (!modal || !title || !body) return;

        if (type === 'terms') {
            title.textContent = 'Terms of Service';
            body.innerHTML = `
                <p style="margin-bottom: 12px;">AzzuPass is a local, client-side password manager. Your master password and vault encryption keys never leave your device.</p>
                <p style="color: var(--gray); font-size: 13.5px;">Because AzzuPass uses zero-knowledge client-side AES-256-GCM encryption, lost master passwords cannot be recovered by any server. Maintain encrypted backups of your vault regularly.</p>
            `;
        } else {
            title.textContent = 'Privacy Policy';
            body.innerHTML = `
                <p style="margin-bottom: 12px;">All vault items are encrypted locally in your browser using PBKDF2-SHA256 (210,000 iterations) and AES-256-GCM before being stored in browser storage.</p>
                <p style="color: var(--gray); font-size: 13.5px;">No passwords or personal data are transmitted to external servers. Optional online breach checks use k-anonymity (sending only the first 5 characters of a SHA-1 hash) and can be disabled anytime in Settings.</p>
            `;
        }
        modal.classList.add('active');
    }

    // ---------- Badges, Audit Log, 2FA Hub, Cards & Notes, Trash ----------

    updateSidebarBadges() {
        const passEl = document.getElementById('password-count');
        const authEl = document.getElementById('auth-code-count');
        const walletEl = document.getElementById('wallet-count');
        const trashEl = document.getElementById('trash-count');

        if (passEl) passEl.textContent = this.state.passwords.length;
        if (authEl) authEl.textContent = this.state.passwords.filter(p => Boolean(p.totpSecret)).length;
        if (walletEl) walletEl.textContent = this.state.cards.length + this.state.notes.length;
        if (trashEl) trashEl.textContent = this.state.trash.length;
    }

    logAudit(action, persist = true) {
        if (!action) return;
        this.state.auditLog.unshift({
            action,
            timestamp: new Date().toISOString()
        });
        if (this.state.auditLog.length > 30) {
            this.state.auditLog.length = 30;
        }
        if (this.state.currentPage === 'security') {
            this.renderAuditLog();
        }
        if (persist) {
            this.scheduleSaveVault();
        }
    }

    renderAuditLog() {
        const list = document.getElementById('audit-log-list');
        if (!list) return;
        if (!this.state.auditLog.length) {
            list.innerHTML = `<p class="text-muted">No recent vault activity recorded.</p>`;
            return;
        }
        list.innerHTML = this.state.auditLog.map(item => `
            <div class="audit-log-item">
                <span><i class="fas fa-circle" style="font-size: 7px; color: var(--primary-light); margin-right: 8px;"></i>${this.escapeHTML(item.action)}</span>
                <span>${this.escapeHTML(new Date(item.timestamp).toLocaleString())}</span>
            </div>
        `).join('');
    }

    startAuthHubTimer() {
        this.stopAuthHubTimer();
        this.authHubTimerTick();
        this.state.authHubTimer = setInterval(() => this.authHubTimerTick(), 1000);
    }

    stopAuthHubTimer() {
        if (this.state.authHubTimer) {
            clearInterval(this.state.authHubTimer);
            this.state.authHubTimer = null;
        }
    }

    authHubTimerTick() {
        if (typeof SecureTOTP === 'undefined') return;
        const remaining = SecureTOTP.getRemainingSeconds(30);
        const timerEl = document.getElementById('auth-global-timer');
        if (timerEl) timerEl.textContent = `${remaining}s`;
        const pct = (remaining / 30) * 100;

        document.querySelectorAll('#authenticator-grid .auth-code-card').forEach(card => {
            const secret = card.dataset.secret;
            if (!secret) return;
            try {
                const otp = SecureTOTP.getOtp(secret);
                const codeEl = card.querySelector('.auth-code-value');
                const barEl = card.querySelector('.totp-progress-fill');
                if (codeEl) codeEl.textContent = `${otp.slice(0, 3)} ${otp.slice(3)}`;
                if (barEl) barEl.style.width = `${pct}%`;
            } catch (e) {
                // Skip invalid secret
            }
        });
    }

    renderAuthenticatorHub() {
        const grid = document.getElementById('authenticator-grid');
        if (!grid) return;
        const q = (this.state.authSearch || '').trim().toLowerCase();
        const entries = this.state.passwords.filter(p => {
            if (!p.totpSecret) return false;
            if (!q) return true;
            return (p.title || '').toLowerCase().includes(q) || (p.username || '').toLowerCase().includes(q);
        });

        if (entries.length === 0) {
            grid.innerHTML = `
                <div class="empty-state" style="grid-column: 1 / -1;">
                    <div class="empty-icon"><i class="fas fa-mobile-alt"></i></div>
                    <h3>No 2FA Accounts Yet</h3>
                    <p>Add a Base32 TOTP secret key to any login in your vault to see live 6-digit codes here.</p>
                </div>
            `;
            return;
        }

        grid.innerHTML = '';
        entries.forEach(entry => {
            const card = document.createElement('div');
            card.className = 'auth-code-card';
            card.dataset.secret = entry.totpSecret;
            const initial = this.escapeHTML((entry.title || '?').charAt(0).toUpperCase());
            const hue = this.getAvatarHue(entry.url || entry.title);
            let formattedOtp = '------';
            if (typeof SecureTOTP !== 'undefined') {
                try {
                    const otp = SecureTOTP.getOtp(entry.totpSecret);
                    formattedOtp = `${otp.slice(0, 3)} ${otp.slice(3)}`;
                } catch (e) {}
            }

            card.innerHTML = `
                <div class="auth-code-header">
                    <div class="password-icon" style="--avatar-hue: ${hue};">${initial}</div>
                    <div class="auth-code-meta">
                        <h3>${this.escapeHTML(entry.title)}</h3>
                        <p>${this.escapeHTML(entry.username)}</p>
                    </div>
                </div>
                <div class="auth-code-display">
                    <span class="auth-code-value">${formattedOtp}</span>
                    <button type="button" class="btn btn-secondary btn-sm auth-copy-btn">
                        <i class="fas fa-copy"></i> Copy
                    </button>
                </div>
                <div class="totp-progress-bar">
                    <div class="totp-progress-fill" style="width: 100%;"></div>
                </div>
            `;

            const copyBtn = card.querySelector('.auth-copy-btn');
            copyBtn.addEventListener('click', () => {
                if (typeof SecureTOTP === 'undefined') return;
                try {
                    const otp = SecureTOTP.getOtp(entry.totpSecret);
                    this.copyToClipboard(otp, true, copyBtn);
                } catch (e) {}
            });
            grid.appendChild(card);
        });
        this.authHubTimerTick();
    }

    setWalletTab(tab) {
        this.state.walletTab = tab === 'notes' ? 'notes' : 'cards';
        document.querySelectorAll('[data-wallet-tab]').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-wallet-tab') === this.state.walletTab);
        });
        const cardsPanel = document.getElementById('cards-panel');
        const notesPanel = document.getElementById('notes-panel');
        if (cardsPanel) cardsPanel.style.display = this.state.walletTab === 'cards' ? 'block' : 'none';
        if (notesPanel) notesPanel.style.display = this.state.walletTab === 'notes' ? 'block' : 'none';
        this.renderWallet();
    }

    detectCardBrand(number) {
        const clean = String(number || '').replace(/\D/g, '');
        if (/^4/.test(clean)) return { name: 'Visa', cls: 'brand-visa' };
        if (/^(5[1-5]|2[2-7])/.test(clean)) return { name: 'Mastercard', cls: 'brand-mastercard' };
        if (/^3[47]/.test(clean)) return { name: 'Amex', cls: 'brand-amex' };
        if (/^6(?:011|5)/.test(clean)) return { name: 'Discover', cls: 'brand-default' };
        return { name: 'Card', cls: 'brand-default' };
    }

    maskCardNumber(number) {
        const clean = String(number || '').replace(/\D/g, '');
        const last4 = clean.slice(-4) || '••••';
        return `•••• •••• •••• ${last4}`;
    }

    formatCardNumber(number) {
        const clean = String(number || '').replace(/\D/g, '');
        return clean.replace(/(\d{4})(?=\d)/g, '$1 ');
    }

    renderWallet() {
        this.updateSidebarBadges();
        const q = (this.state.walletSearch || '').trim().toLowerCase();

        // Render Payment Cards
        const cardsGrid = document.getElementById('cards-grid');
        if (cardsGrid) {
            const filteredCards = this.state.cards.filter(c =>
                !q ||
                (c.label || '').toLowerCase().includes(q) ||
                (c.holder || '').toLowerCase().includes(q) ||
                (c.notes || '').toLowerCase().includes(q)
            );
            if (filteredCards.length === 0) {
                cardsGrid.innerHTML = `
                    <div class="empty-state" style="grid-column: 1 / -1;">
                        <div class="empty-icon"><i class="fas fa-credit-card"></i></div>
                        <h3>No Payment Cards</h3>
                        <p>Store debit or credit cards securely with AES-256-GCM encryption.</p>
                    </div>
                `;
            } else {
                cardsGrid.innerHTML = '';
                filteredCards.forEach(card => {
                    const brand = this.detectCardBrand(card.number);
                    const el = document.createElement('div');
                    el.className = `payment-card-ui ${brand.cls}`;
                    el.innerHTML = `
                        <div class="payment-card-top">
                            <span class="payment-card-label">${this.escapeHTML(card.label)}</span>
                            <span class="payment-card-brand">${brand.name}</span>
                        </div>
                        <div class="card-chip"></div>
                        <div class="card-number-row">
                            <span class="card-num-text" data-revealed="false">${this.escapeHTML(this.maskCardNumber(card.number))}</span>
                            <div style="display: flex; gap: 4px;">
                                <button type="button" class="copy-btn card-reveal-num" title="Reveal card number"><i class="fas fa-eye"></i></button>
                                <button type="button" class="copy-btn card-copy-num" title="Copy card number"><i class="fas fa-copy"></i></button>
                            </div>
                        </div>
                        <div class="card-meta-row">
                            <div class="card-meta-block">
                                <span>Cardholder</span>
                                <strong>${this.escapeHTML(card.holder)}</strong>
                            </div>
                            <div class="card-meta-block">
                                <span>Expires</span>
                                <strong>${this.escapeHTML(card.expiry)}</strong>
                            </div>
                            <div class="card-meta-block">
                                <span>CVV</span>
                                <div style="display: flex; align-items: center; gap: 4px;">
                                    <strong class="card-cvv-text" data-revealed="false">•••</strong>
                                    <button type="button" class="copy-btn card-reveal-cvv" title="Reveal CVV" style="min-width: 22px; min-height: 22px;"><i class="fas fa-eye"></i></button>
                                    <button type="button" class="copy-btn card-copy-cvv" title="Copy CVV" style="min-width: 22px; min-height: 22px;"><i class="fas fa-copy"></i></button>
                                </div>
                            </div>
                        </div>
                        <div class="payment-card-footer">
                            <span style="font-size: 12px; color: rgba(248,250,252,0.72); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${this.escapeHTML(card.notes || 'Encrypted card')}</span>
                            <div style="display: flex; gap: 6px; flex-shrink: 0;">
                                <button type="button" class="btn btn-secondary btn-sm card-edit-btn">Edit</button>
                                <button type="button" class="btn btn-danger btn-sm card-del-btn"><i class="fas fa-trash"></i></button>
                            </div>
                        </div>
                    `;
                    el.querySelector('.card-reveal-num').addEventListener('click', (e) => {
                        const span = el.querySelector('.card-num-text');
                        const shown = span.dataset.revealed === 'true';
                        span.dataset.revealed = shown ? 'false' : 'true';
                        span.textContent = shown ? this.maskCardNumber(card.number) : this.formatCardNumber(card.number);
                        e.currentTarget.querySelector('i').className = shown ? 'fas fa-eye' : 'fas fa-eye-slash';
                    });
                    el.querySelector('.card-copy-num').addEventListener('click', (e) => {
                        this.copyToClipboard(String(card.number || '').replace(/\s+/g, ''), true, e.currentTarget);
                    });
                    el.querySelector('.card-reveal-cvv').addEventListener('click', (e) => {
                        const span = el.querySelector('.card-cvv-text');
                        const shown = span.dataset.revealed === 'true';
                        span.dataset.revealed = shown ? 'false' : 'true';
                        span.textContent = shown ? '•••' : card.cvv;
                        e.currentTarget.querySelector('i').className = shown ? 'fas fa-eye' : 'fas fa-eye-slash';
                    });
                    el.querySelector('.card-copy-cvv').addEventListener('click', (e) => {
                        this.copyToClipboard(card.cvv, true, e.currentTarget);
                    });
                    el.querySelector('.card-edit-btn').addEventListener('click', () => this.openCardModal(card.id));
                    el.querySelector('.card-del-btn').addEventListener('click', () => this.deleteCard(card.id));
                    cardsGrid.appendChild(el);
                });
            }
        }

        // Render Secure Notes
        const notesGrid = document.getElementById('notes-grid');
        if (notesGrid) {
            const filteredNotes = this.state.notes.filter(n =>
                !q ||
                (n.title || '').toLowerCase().includes(q) ||
                (n.category || '').toLowerCase().includes(q) ||
                (n.content || '').toLowerCase().includes(q)
            );
            if (filteredNotes.length === 0) {
                notesGrid.innerHTML = `
                    <div class="empty-state" style="grid-column: 1 / -1;">
                        <div class="empty-icon"><i class="fas fa-sticky-note"></i></div>
                        <h3>No Secure Notes</h3>
                        <p>Keep recovery codes, SSH keys, software licenses, and sensitive notes encrypted.</p>
                    </div>
                `;
            } else {
                notesGrid.innerHTML = '';
                filteredNotes.forEach(note => {
                    const el = document.createElement('div');
                    el.className = 'secure-note-card';
                    el.innerHTML = `
                        <div class="secure-note-header">
                            <div>
                                <h3>${this.escapeHTML(note.title)}</h3>
                                <span class="category-badge">${this.escapeHTML(note.category || 'General')}</span>
                            </div>
                            <button type="button" class="copy-btn note-copy-btn" title="Copy note"><i class="fas fa-copy"></i></button>
                        </div>
                        <div class="secure-note-body">${this.escapeHTML(note.content)}</div>
                        <div class="secure-note-footer">
                            <span class="text-muted">${this.escapeHTML(new Date(note.updatedAt || note.createdAt).toLocaleDateString())}</span>
                            <div style="display: flex; gap: 8px;">
                                <button type="button" class="btn btn-secondary btn-sm note-edit-btn">Edit</button>
                                <button type="button" class="btn btn-danger btn-sm note-del-btn"><i class="fas fa-trash"></i></button>
                            </div>
                        </div>
                    `;
                    el.querySelector('.note-copy-btn').addEventListener('click', (e) => {
                        this.copyToClipboard(note.content, true, e.currentTarget);
                    });
                    el.querySelector('.note-edit-btn').addEventListener('click', () => this.openNoteModal(note.id));
                    el.querySelector('.note-del-btn').addEventListener('click', () => this.deleteNote(note.id));
                    notesGrid.appendChild(el);
                });
            }
        }
    }

    openCardModal(cardId = null) {
        if (this.state.vaultLocked) return;
        document.getElementById('card-form').reset();
        document.getElementById('card-id').value = '';
        document.getElementById('card-modal-title').textContent = 'Add Payment Card';

        if (cardId) {
            const card = this.state.cards.find(c => c.id === cardId);
            if (card) {
                document.getElementById('card-modal-title').textContent = 'Edit Payment Card';
                document.getElementById('card-id').value = card.id;
                document.getElementById('card-label').value = card.label;
                document.getElementById('card-holder').value = card.holder;
                document.getElementById('card-number').value = this.formatCardNumber(card.number);
                document.getElementById('card-expiry').value = card.expiry;
                document.getElementById('card-cvv').value = card.cvv;
                document.getElementById('card-notes').value = card.notes || '';
            }
        }
        document.getElementById('card-modal').classList.add('active');
        document.getElementById('card-label').focus();
    }

    async saveCard() {
        if (this.state.vaultLocked) return;
        const id = document.getElementById('card-id').value;
        const label = document.getElementById('card-label').value.trim();
        const holder = document.getElementById('card-holder').value.trim();
        const number = document.getElementById('card-number').value.replace(/\D/g, '');
        const expiry = document.getElementById('card-expiry').value.trim();
        const cvv = document.getElementById('card-cvv').value.trim();
        const notes = document.getElementById('card-notes').value.trim();

        if (!label || !holder || number.length < 12 || !expiry || !cvv) {
            this.showNotification('Please fill in valid card details', 'error');
            return;
        }

        const now = new Date().toISOString();
        if (id) {
            const idx = this.state.cards.findIndex(c => c.id === id);
            if (idx !== -1) {
                this.state.cards[idx] = { ...this.state.cards[idx], label, holder, number, expiry, cvv, notes, updatedAt: now };
            }
            this.logAudit(`Updated card "${label}"`, false);
        } else {
            this.state.cards.unshift({
                id: `card_${Date.now()}_${CryptoVault.randomInt(10000)}`,
                label, holder, number, expiry, cvv, notes, createdAt: now, updatedAt: now
            });
            this.logAudit(`Added card "${label}"`, false);
        }

        await this.saveVault();
        this.closeAllModals();
        this.setWalletTab('cards');
        this.showNotification('Payment card saved', 'success');
    }

    async deleteCard(cardId) {
        const card = this.state.cards.find(c => c.id === cardId);
        if (!card) return;
        const confirmed = await this.showConfirmModal({
            title: 'Move Card to Trash?',
            message: `Move "${card.label}" to Trash?`,
            confirmText: 'Move to Trash',
            danger: true
        });
        if (!confirmed) return;

        this.state.cards = this.state.cards.filter(c => c.id !== cardId);
        this.state.trash.unshift({
            trashId: `tr_${Date.now()}_${CryptoVault.randomInt(10000)}`,
            itemType: 'card',
            deletedAt: new Date().toISOString(),
            item: card
        });
        this.logAudit(`Moved card "${card.label}" to Trash`, false);
        await this.saveVault();
        this.renderWallet();
        this.showNotification('Card moved to Trash', 'info');
    }

    openNoteModal(noteId = null) {
        if (this.state.vaultLocked) return;
        document.getElementById('note-form').reset();
        document.getElementById('note-id').value = '';
        document.getElementById('note-modal-title').textContent = 'Add Secure Note';

        if (noteId) {
            const note = this.state.notes.find(n => n.id === noteId);
            if (note) {
                document.getElementById('note-modal-title').textContent = 'Edit Secure Note';
                document.getElementById('note-id').value = note.id;
                document.getElementById('note-title').value = note.title;
                document.getElementById('note-category').value = note.category || 'General';
                document.getElementById('note-content').value = note.content;
            }
        }
        document.getElementById('note-modal').classList.add('active');
        document.getElementById('note-title').focus();
    }

    async saveNote() {
        if (this.state.vaultLocked) return;
        const id = document.getElementById('note-id').value;
        const title = document.getElementById('note-title').value.trim();
        const category = document.getElementById('note-category').value;
        const content = document.getElementById('note-content').value.trim();

        if (!title || !content) {
            this.showNotification('Please provide a title and note content', 'error');
            return;
        }

        const now = new Date().toISOString();
        if (id) {
            const idx = this.state.notes.findIndex(n => n.id === id);
            if (idx !== -1) {
                this.state.notes[idx] = { ...this.state.notes[idx], title, category, content, updatedAt: now };
            }
            this.logAudit(`Updated note "${title}"`, false);
        } else {
            this.state.notes.unshift({
                id: `note_${Date.now()}_${CryptoVault.randomInt(10000)}`,
                title, category, content, createdAt: now, updatedAt: now
            });
            this.logAudit(`Added note "${title}"`, false);
        }

        await this.saveVault();
        this.closeAllModals();
        this.setWalletTab('notes');
        this.showNotification('Secure note saved', 'success');
    }

    async deleteNote(noteId) {
        const note = this.state.notes.find(n => n.id === noteId);
        if (!note) return;
        const confirmed = await this.showConfirmModal({
            title: 'Move Note to Trash?',
            message: `Move "${note.title}" to Trash?`,
            confirmText: 'Move to Trash',
            danger: true
        });
        if (!confirmed) return;

        this.state.notes = this.state.notes.filter(n => n.id !== noteId);
        this.state.trash.unshift({
            trashId: `tr_${Date.now()}_${CryptoVault.randomInt(10000)}`,
            itemType: 'note',
            deletedAt: new Date().toISOString(),
            item: note
        });
        this.logAudit(`Moved note "${note.title}" to Trash`, false);
        await this.saveVault();
        this.renderWallet();
        this.showNotification('Note moved to Trash', 'info');
    }

    renderTrash() {
        this.updateSidebarBadges();
        const container = document.getElementById('trash-list');
        const emptyBtn = document.getElementById('empty-trash-btn');
        if (!container) return;

        if (emptyBtn) emptyBtn.disabled = this.state.trash.length === 0;

        if (this.state.trash.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <div class="empty-icon"><i class="fas fa-trash-alt"></i></div>
                    <h3>Trash is Empty</h3>
                    <p>Deleted passwords, cards, and notes appear here so you can recover them if needed.</p>
                </div>
            `;
            return;
        }

        container.innerHTML = '';
        this.state.trash.forEach(entry => {
            const label = entry.item?.title || entry.item?.label || 'Untitled Item';
            const sub = entry.item?.username || entry.item?.holder || entry.item?.category || '';
            const row = document.createElement('div');
            row.className = 'trash-item';
            row.innerHTML = `
                <div class="trash-item-left">
                    <span class="trash-type-pill">${this.escapeHTML(entry.itemType)}</span>
                    <div class="password-details">
                        <h4>${this.escapeHTML(label)}</h4>
                        <p>${this.escapeHTML(sub)}${sub ? ' • ' : ''}Deleted ${this.escapeHTML(new Date(entry.deletedAt).toLocaleString())}</p>
                    </div>
                </div>
                <div class="trash-item-actions">
                    <button type="button" class="btn btn-secondary btn-sm trash-restore-btn">
                        <i class="fas fa-undo"></i> Restore
                    </button>
                    <button type="button" class="btn btn-danger btn-sm trash-purge-btn">
                        <i class="fas fa-times"></i> Delete Forever
                    </button>
                </div>
            `;
            row.querySelector('.trash-restore-btn').addEventListener('click', () => this.restoreTrashItem(entry.trashId));
            row.querySelector('.trash-purge-btn').addEventListener('click', () => this.purgeTrashItem(entry.trashId));
            container.appendChild(row);
        });
    }

    async restoreTrashItem(trashId) {
        const idx = this.state.trash.findIndex(t => t.trashId === trashId);
        if (idx === -1) return;
        const [entry] = this.state.trash.splice(idx, 1);

        if (entry.itemType === 'card') {
            this.state.cards.unshift(entry.item);
        } else if (entry.itemType === 'note') {
            this.state.notes.unshift(entry.item);
        } else {
            this.state.passwords.unshift(entry.item);
        }

        const label = entry.item?.title || entry.item?.label || 'Item';
        this.logAudit(`Restored "${label}" from Trash`, false);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.updateSidebarBadges();
        this.renderTrash();
        this.showNotification(`Restored "${label}"`, 'success');
    }

    async purgeTrashItem(trashId) {
        const entry = this.state.trash.find(t => t.trashId === trashId);
        if (!entry) return;
        const label = entry.item?.title || entry.item?.label || 'this item';
        const confirmed = await this.showConfirmModal({
            title: 'Delete Forever?',
            message: `Permanently delete "${label}"? This cannot be undone.`,
            confirmText: 'Delete Forever',
            danger: true
        });
        if (!confirmed) return;

        this.state.trash = this.state.trash.filter(t => t.trashId !== trashId);
        this.logAudit(`Permanently deleted "${label}"`, false);
        await this.saveVault();
        this.renderTrash();
        this.showNotification('Permanently deleted', 'info');
    }

    async emptyTrash() {
        if (this.state.trash.length === 0) return;
        const count = this.state.trash.length;
        const confirmed = await this.showConfirmModal({
            title: 'Empty Trash?',
            message: `Permanently erase all ${count} item${count === 1 ? '' : 's'} in Trash? This cannot be undone.`,
            confirmText: 'Empty Trash',
            danger: true
        });
        if (!confirmed) return;

        this.state.trash = [];
        this.logAudit(`Emptied Trash (${count} items)`, false);
        await this.saveVault();
        this.renderTrash();
        this.showNotification('Trash emptied', 'success');
    }

    // ---------- Demo Vault Initialization ----------

    async initDemoData() {
        if (localStorage.getItem('securepass_demo_initialized')) {
            return;
        }

        if (!localStorage.getItem('securepass_user')) {
            const now = new Date().toISOString();
            const auth = await CryptoVault.deriveAuthHash('demo123');
            const demoUser = {
                name: 'Demo User',
                email: 'demo@example.com',
                auth,
                isDemo: true,
                createdAt: now,
                lastPasswordChange: now
            };

            const demoPasswords = [
                {
                    id: '1',
                    title: 'Gmail',
                    url: 'https://gmail.com',
                    username: 'demo@gmail.com',
                    category: 'Personal',
                    password: 'StrongPass123!',
                    totpSecret: '',
                    notes: 'Personal email account',
                    favorite: true,
                    strength: 7,
                    createdAt: '2025-01-15T10:30:00Z',
                    updatedAt: '2025-01-15T10:30:00Z'
                },
                {
                    id: '2',
                    title: 'Facebook',
                    url: 'https://facebook.com',
                    username: 'demo_user',
                    category: 'Social',
                    password: 'FbSecure2025!',
                    totpSecret: '',
                    notes: 'Social media account',
                    favorite: false,
                    strength: 7,
                    createdAt: '2025-02-20T14:45:00Z',
                    updatedAt: '2025-02-20T14:45:00Z'
                },
                {
                    id: '3',
                    title: 'Bank Account',
                    url: 'https://mybank.com',
                    username: 'demo123',
                    category: 'Financial',
                    password: 'BankPass$2025#Secure',
                    totpSecret: 'JBSWY3DPEHPK3PXP',
                    notes: 'Primary bank account (includes sample 2FA code)',
                    favorite: true,
                    strength: 10,
                    createdAt: '2026-08-10T09:15:00Z',
                    updatedAt: '2026-08-10T09:15:00Z'
                },
                {
                    id: '4',
                    title: 'Netflix',
                    url: 'https://netflix.com',
                    username: 'demo@example.com',
                    category: 'Entertainment',
                    password: 'NetflixWatch!25',
                    totpSecret: '',
                    notes: 'Streaming service',
                    favorite: false,
                    strength: 7,
                    createdAt: '2026-09-05T16:20:00Z',
                    updatedAt: '2026-09-05T16:20:00Z'
                },
                {
                    id: '5',
                    title: 'Amazon',
                    url: 'https://amazon.com',
                    username: 'demo_user',
                    category: 'Shopping',
                    password: 'AmazonShop#2025!',
                    totpSecret: '',
                    notes: 'Online shopping account',
                    favorite: true,
                    strength: 9,
                    createdAt: '2026-10-12T11:10:00Z',
                    updatedAt: '2026-10-12T11:10:00Z'
                }
            ];

            const demoCards = [
                {
                    id: 'card_demo_1',
                    label: 'Personal Visa',
                    holder: 'Demo User',
                    number: '4532019283745519',
                    expiry: '09/28',
                    cvv: '842',
                    notes: 'Primary online shopping card',
                    createdAt: '2026-06-15T10:00:00Z',
                    updatedAt: '2026-06-15T10:00:00Z'
                }
            ];

            const demoNotes = [
                {
                    id: 'note_demo_1',
                    title: 'Home Wi-Fi & Recovery',
                    category: 'Recovery Keys',
                    content: 'Network: AzzuHome-5G\nBackup PIN: 482910\nRouter Admin: 192.168.1.1',
                    createdAt: '2026-07-01T12:00:00Z',
                    updatedAt: '2026-07-01T12:00:00Z'
                }
            ];

            const demoVault = {
                passwords: demoPasswords,
                cards: demoCards,
                notes: demoNotes,
                trash: [],
                auditLog: [
                    { action: 'Demo vault initialized', timestamp: now }
                ],
                settings: {
                    theme: 'dark',
                    autoLock: true,
                    autoLockTime: 5,
                    breachAlerts: true,
                    defaultLength: 16,
                    clearClipboard: true,
                    autofill: true,
                    breachCheck: true,
                    analytics: false,
                    vaultView: 'grid'
                }
            };

            const encryptedVault = await CryptoVault.encrypt(JSON.stringify(demoVault), 'demo123');
            localStorage.setItem('securepass_user', JSON.stringify(demoUser));
            localStorage.setItem('securepass_vault', encryptedVault);
            localStorage.setItem('securepass_demo_initialized', 'true');
        }
    }
}

window.addEventListener('DOMContentLoaded', () => {
    window.securePass = new SecurePass();
});
