// SecurePass Password Manager - Client-Side AES-256-GCM Encrypted Vault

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
        // Detect v2 AES-GCM JSON payload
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
            // If payload was v2 JSON and decryption failed (wrong key / tampered), rethrow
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
            settings: {},
            vaultLocked: true,
            autoLockTimer: null,
            clipboardTimer: null,
            lastCopiedValue: null,
            totpViewTimer: null,
            currentPage: 'dashboard',
            activeFilter: 'all',
            activeCategory: 'all',
            sortBy: 'newest',
            searchQuery: '',
            generatorMode: 'random',
            breachedIds: new Set(),
            selectMode: false,
            selectedIds: new Set()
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
        this.generatePassword();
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

    getInitials(name) {
        const parts = String(name || 'U').trim().split(/\s+/).filter(Boolean);
        if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
        return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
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

        // Register password strength check
        const registerPasswordInput = document.getElementById('register-password');
        if (registerPasswordInput) {
            registerPasswordInput.addEventListener('input', (e) => {
                this.checkPasswordStrength(e.target.value, 'strength-fill', 'strength-label');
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
        if (mobileMenuBtn) {
            mobileMenuBtn.addEventListener('click', () => this.toggleMobileSidebar());
        }
        if (closeMobileMenuBtn) {
            closeMobileMenuBtn.addEventListener('click', () => this.closeMobileSidebar());
        }
        if (sidebarBackdrop) {
            sidebarBackdrop.addEventListener('click', () => this.closeMobileSidebar());
        }

        // Navigation
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const page = item.getAttribute('data-page');
                this.switchPage(page);
                this.closeMobileSidebar();
            });
        });

        // Dashboard clickable cards & View All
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
            this.generatePasswordForForm('password-value', 'toggle-password-visibility');
        });

        // Edit password modal listeners (bound ONCE!)
        document.getElementById('update-password').addEventListener('click', () => {
            this.updatePassword();
        });
        document.getElementById('delete-password-btn').addEventListener('click', () => {
            this.deletePassword();
        });
        document.getElementById('edit-generate').addEventListener('click', () => {
            this.generatePasswordForForm('edit-password-value', 'toggle-edit-password');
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
        document.getElementById('view-delete-btn').addEventListener('click', () => {
            const id = document.getElementById('view-password-modal').dataset.passwordId;
            if (id) this.deletePasswordById(id);
        });

        // Password Generator
        document.querySelectorAll('[data-gen-mode]').forEach(btn => {
            btn.addEventListener('click', () => {
                this.setGeneratorMode(btn.getAttribute('data-gen-mode'));
            });
        });

        document.getElementById('generate-password').addEventListener('click', () => {
            this.generatePassword();
        });

        document.getElementById('copy-password').addEventListener('click', () => {
            const text = document.getElementById('generated-password').textContent;
            if (text && !text.startsWith('Click Generate')) {
                this.copyToClipboard(text, true);
            }
        });

        document.getElementById('save-generated-password').addEventListener('click', () => {
            const text = document.getElementById('generated-password').textContent;
            this.showAddPasswordModal(text);
        });

        document.getElementById('length-slider').addEventListener('input', (e) => {
            document.getElementById('length-value').textContent = e.target.value;
            this.generatePassword();
        });

        document.querySelectorAll('#random-generator-settings input[type="checkbox"]').forEach(checkbox => {
            checkbox.addEventListener('change', () => {
                this.generatePassword();
            });
        });

        document.getElementById('word-count-slider').addEventListener('input', (e) => {
            document.getElementById('word-count-value').textContent = e.target.value;
            this.generatePassword();
        });

        document.getElementById('passphrase-separator').addEventListener('change', () => {
            this.generatePassword();
        });

        document.querySelectorAll('#passphrase-generator-settings input[type="checkbox"]').forEach(checkbox => {
            checkbox.addEventListener('change', () => {
                this.generatePassword();
            });
        });

        // Lock & Logout buttons
        document.getElementById('lock-vault-btn').addEventListener('click', () => {
            this.lockVault(false);
        });
        document.getElementById('logout-btn').addEventListener('click', () => {
            this.handleLogout();
        });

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
                this.generatePassword();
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

        document.getElementById('vault-search').addEventListener('input', (e) => {
            this.handleSearchInput(e.target.value, false);
        });

        // Recent passwords click -> View Details modal
        document.getElementById('recent-passwords').addEventListener('click', (e) => {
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
                if (!parsed.isDemo && !window.confirm('An account already exists on this browser. Replace it with the new vault?')) {
                    return;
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
                settings: {
                    theme: 'dark',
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
            }, 800);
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
            let needsUpgrade = decrypted.needsMigration || !userData.auth;
            if (needsUpgrade) {
                userData.auth = await CryptoVault.deriveAuthHash(password);
                delete userData.passwordHash;
                localStorage.setItem('securepass_user', JSON.stringify(userData));
                const upgradedVault = await CryptoVault.encrypt(JSON.stringify(vaultData), password);
                localStorage.setItem('securepass_vault', upgradedVault);
            }

            if (vaultData.settings && vaultData.settings.twoFactorEnabled) {
                this.prompt2FAForLogin(vaultData, (verified) => {
                    if (verified) {
                        this.completeLogin(userData, vaultData, password);
                    }
                });
            } else {
                this.completeLogin(userData, vaultData, password);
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

            const finishUnlock = () => {
                passwordInput.value = '';
                this.resetVisibilityField('unlock-password', 'toggle-unlock-password');
                this.hideLockScreen();
                this.completeLogin(userData, vaultData, password);
            };

            if (vaultData.settings && vaultData.settings.twoFactorEnabled) {
                this.prompt2FAForLogin(vaultData, (verified) => {
                    if (verified) finishUnlock();
                });
            } else {
                finishUnlock();
            }
        } catch (error) {
            this.showNotification('Failed to unlock vault', 'error');
        }
    }

    completeLogin(userData, vaultData, password) {
        this.state.isLoggedIn = true;
        this.state.currentUser = userData;
        this.state.passwords = Array.isArray(vaultData.passwords) ? vaultData.passwords : [];
        this.state.settings = {
            theme: 'dark',
            autoLock: true,
            autoLockTime: 5,
            breachAlerts: true,
            defaultLength: 16,
            clearClipboard: true,
            autofill: true,
            breachCheck: true,
            analytics: false,
            ...(vaultData.settings || {})
        };
        this.state.masterKey = password;
        this.state.vaultLocked = false;

        // Heal missing, numeric, or duplicate IDs (e.g. from legacy imports) and recalculate strength
        let needsIdRepair = false;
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
        if (needsIdRepair) {
            this.saveVault();
        }

        this.applyTheme(this.state.settings.theme);
        this.loadSettingsIntoUI();
        this.updateSecurityCenterDisplay();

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
        this.state.vaultLocked = true;
        this.state.breachedIds.clear();
        this.state.selectMode = false;
        this.state.selectedIds.clear();

        if (this.state.totpViewTimer) {
            clearInterval(this.state.totpViewTimer);
            this.state.totpViewTimer = null;
        }

        const vaultEl = document.getElementById('password-vault');
        const recentEl = document.getElementById('recent-passwords');
        const viewBody = document.getElementById('view-password-body');
        if (vaultEl) vaultEl.innerHTML = '';
        if (recentEl) recentEl.innerHTML = '';
        if (viewBody) viewBody.innerHTML = '';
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

        if (page === 'vault') {
            this.renderFilteredVault();
        } else if (page === 'dashboard') {
            this.updateDashboard();
        } else if (page === 'security') {
            this.updateSecurityStatus();
            this.refreshSecurityReport();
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

        if (prefilledPassword && !prefilledPassword.startsWith('Click Generate')) {
            document.getElementById('password-value').value = prefilledPassword;
        }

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

        let url = '';
        if (rawUrl) {
            url = this.sanitizeUrl(rawUrl.includes('://') ? rawUrl : `https://${rawUrl}`);
            if (!url) {
                this.showNotification('Please enter a valid http/https website URL', 'error');
                return;
            }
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
            url,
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
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();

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

        let url = '';
        if (rawUrl) {
            url = this.sanitizeUrl(rawUrl.includes('://') ? rawUrl : `https://${rawUrl}`);
            if (!url) {
                this.showNotification('Please enter a valid http/https website URL', 'error');
                return;
            }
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

        const updatedEntry = {
            ...this.state.passwords[index],
            title,
            url,
            username,
            category,
            password,
            totpSecret,
            notes,
            favorite,
            strength: this.calculatePasswordStrength(password),
            updatedAt: new Date().toISOString()
        };

        this.state.passwords[index] = updatedEntry;
        this.state.breachedIds.delete(id);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();

        this.closeAllModals();
        this.showNotification('Password updated successfully', 'success');
        this.checkSinglePasswordBreach(updatedEntry);
    }

    deletePassword() {
        const id = document.getElementById('edit-password-id').value;
        this.deletePasswordById(id);
    }

    async deletePasswordById(id) {
        if (this.state.vaultLocked || !this.state.masterKey) return;
        if (!window.confirm('Are you sure you want to delete this password?')) return;

        this.state.passwords = this.state.passwords.filter(p => String(p.id) !== String(id));
        this.state.breachedIds.delete(String(id));
        this.state.breachedIds.delete(id);
        await this.saveVault();

        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();

        this.closeAllModals();
        this.showNotification('Password deleted successfully', 'success');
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

        if (!window.confirm(`Are you sure you want to delete ${count} selected password${count === 1 ? '' : 's'}?`)) {
            return;
        }

        this.state.passwords = this.state.passwords.filter(p => !this.state.selectedIds.has(String(p.id)));
        this.state.selectedIds.forEach(id => this.state.breachedIds.delete(id));
        this.state.selectedIds.clear();
        this.state.selectMode = false;

        await this.saveVault();
        this.loadPasswords();
        this.updateDashboard();
        this.refreshSecurityReport();
        this.updateNotifications();
        this.showNotification(`Deleted ${count} password${count === 1 ? '' : 's'}`, 'success');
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
        if (globalInput && globalInput.value !== this.state.searchQuery) {
            globalInput.value = this.state.searchQuery;
        }
        if (vaultInput && vaultInput.value !== this.state.searchQuery) {
            vaultInput.value = this.state.searchQuery;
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
        const isBreached = this.state.breachedIds.has(password.id);

        card.innerHTML = `
            <div class="password-card-header">
                <div class="password-card-title">
                    ${this.state.selectMode ? `<input type="checkbox" class="card-select-checkbox" aria-label="Select ${safeTitle}" ${isSelected ? 'checked' : ''}>` : ''}
                    <div class="password-icon">${initial}</div>
                    <h3 title="${safeTitle}">${safeTitle}</h3>
                </div>
                <button type="button" class="favorite-btn ${password.favorite ? 'active' : ''}" title="Toggle favorite" aria-label="Toggle favorite">
                    <i class="${password.favorite ? 'fas' : 'far'} fa-star"></i>
                </button>
            </div>

            ${safeUrl ? `<a href="${this.escapeHTML(safeUrl)}" target="_blank" rel="noopener noreferrer" class="password-card-url">${this.escapeHTML(domain || safeUrl)} <i class="fas fa-external-link-alt" style="font-size: 11px;"></i></a>` : ''}

            <div class="password-card-details">
                <div class="password-card-field">
                    <label>Username:</label>
                    <div class="value">
                        <span>${safeUsername}</span>
                        <button type="button" class="copy-btn copy-username-btn" title="Copy username" aria-label="Copy username">
                            <i class="fas fa-copy"></i>
                        </button>
                    </div>
                </div>
                <div class="password-card-field">
                    <label>Password:</label>
                    <div class="value">
                        <span class="password-hidden">••••••••</span>
                        <div style="display: flex; align-items: center; gap: 4px; flex-shrink: 0;">
                            <button type="button" class="copy-btn copy-password-btn" title="Copy password" aria-label="Copy password">
                                <i class="fas fa-copy"></i>
                            </button>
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

        card.querySelector('.copy-username-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            this.copyToClipboard(password.username, false);
        });

        card.querySelector('.copy-password-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            this.copyToClipboard(password.password, true);
        });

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

        document.getElementById('view-password-icon').textContent = (entry.title || '?').charAt(0).toUpperCase();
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
                    <div style="display: flex; gap: 6px;">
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
            <div class="detail-row" style="margin-bottom: 0;">
                <p class="text-muted">Created: ${this.escapeHTML(createdText)} &bull; Updated: ${this.escapeHTML(updatedText)}</p>
            </div>
        `;

        const copyUrlBtn = body.querySelector('#view-copy-url');
        if (copyUrlBtn) {
            copyUrlBtn.addEventListener('click', () => this.copyToClipboard(safeUrl, false));
        }

        body.querySelector('#view-copy-username').addEventListener('click', () => {
            this.copyToClipboard(entry.username, false);
        });

        body.querySelector('#view-copy-password').addEventListener('click', () => {
            this.copyToClipboard(entry.password, true);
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

            body.querySelector('#view-copy-totp').addEventListener('click', () => {
                const otp = SecureTOTP.getOtp(entry.totpSecret);
                this.copyToClipboard(otp, true);
            });
        }

        modal.classList.add('active');
    }

    // ---------- Dashboard & Security Analytics ----------

    updateDashboard() {
        document.getElementById('total-passwords').textContent = this.state.passwords.length;

        const strongPasswords = this.state.passwords.filter(p => p.strength >= 8).length;
        const weakPasswords = this.state.passwords.filter(p => p.strength < 5).length;
        const oldPasswords = this.state.passwords.filter(p => this.isOldPassword(p)).length;

        document.getElementById('strong-passwords').textContent = strongPasswords;
        document.getElementById('weak-passwords').textContent = weakPasswords;
        document.getElementById('old-passwords').textContent = oldPasswords;

        this.updateRecentPasswords();
        this.updateSecurityAlerts();
        this.updateNotifications();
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
            const initial = this.escapeHTML((password.title || '?').charAt(0).toUpperCase());

            return `
                <div class="password-item clickable-password" data-id="${this.escapeHTML(password.id)}">
                    <div class="password-icon">${initial}</div>
                    <div class="password-details">
                        <h4>${safeTitle}</h4>
                        <p>${safeUser}</p>
                    </div>
                    <div class="password-strength">
                        <div class="strength-dot ${strengthClass}"></div>
                        <div class="strength-dot ${strengthClass}"></div>
                        <div class="strength-dot ${strengthClass}"></div>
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
                action: () => { this.switchPage('vault'); this.filterPasswords('weak'); }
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
                icon: 'fa-street-view',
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
        this.generatePassword();
    }

    generatePassword() {
        if (this.state.generatorMode === 'passphrase') {
            this.generatePassphrase();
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

        // Guarantee at least one character from each selected pool when length allows
        pools.forEach(pool => {
            if (chars.length < length) {
                chars.push(pool[CryptoVault.randomInt(pool.length)]);
            }
        });

        while (chars.length < length) {
            let candidate = fullCharset[CryptoVault.randomInt(fullCharset.length)];
            if (noRepeating && chars.length > 0 && candidate === chars[chars.length - 1] && fullCharset.length > 1) {
                continue;
            }
            chars.push(candidate);
        }

        // Fisher-Yates CSPRNG shuffle
        for (let i = chars.length - 1; i > 0; i--) {
            const j = CryptoVault.randomInt(i + 1);
            [chars[i], chars[j]] = [chars[j], chars[i]];
        }

        // If noRepeating is enabled and shuffle placed identical neighbors, fix locally
        if (noRepeating && fullCharset.length > 1) {
            for (let i = 1; i < chars.length; i++) {
                while (chars[i] === chars[i - 1]) {
                    chars[i] = fullCharset[CryptoVault.randomInt(fullCharset.length)];
                }
            }
        }

        document.getElementById('generated-password').textContent = chars.join('');
        this.updatePasswordStrength();
    }

    generatePassphrase() {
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

        document.getElementById('generated-password').textContent = passphrase;
        this.updatePasswordStrength();
    }

    generatePasswordForForm(inputId = 'password-value', toggleButtonId = 'toggle-password-visibility') {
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

        const input = document.getElementById(inputId);
        const toggleBtn = document.getElementById(toggleButtonId);
        if (input) {
            input.value = chars.join('');
            input.type = 'text';
        }
        if (toggleBtn) {
            const icon = toggleBtn.querySelector('i');
            if (icon) icon.className = 'fas fa-eye-slash';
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
        const password = document.getElementById('generated-password').textContent;
        const analysis = this.analyzePasswordStrength(password);
        const visual = document.getElementById('strength-visual');
        const text = document.getElementById('strength-text');
        const crackTime = document.getElementById('crack-time');
        const entropyBits = document.getElementById('entropy-bits');

        if (!visual || !text || !crackTime) return;

        if (analysis.level === 'strong') {
            visual.className = 'strength-fill strong';
            visual.style.width = '100%';
        } else if (analysis.level === 'medium') {
            visual.className = 'strength-fill medium';
            visual.style.width = '66%';
        } else {
            visual.className = 'strength-fill weak';
            visual.style.width = '33%';
        }
        text.textContent = analysis.label;
        crackTime.textContent = analysis.crackTime;
        if (entropyBits) entropyBits.textContent = String(analysis.entropyBits);
    }

    // ---------- Clipboard ----------

    async copyToClipboard(text, isSensitive = false) {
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
        // Master password last changed
        const masterStatus = document.getElementById('master-password-status');
        if (masterStatus && this.state.currentUser) {
            const changedAt = this.state.currentUser.lastPasswordChange || this.state.currentUser.createdAt;
            if (changedAt) {
                const days = Math.max(0, Math.floor((Date.now() - new Date(changedAt).getTime()) / 86400000));
                masterStatus.textContent = days === 0 ? 'Last changed: Today' : `Last changed: ${days} day${days === 1 ? '' : 's'} ago`;
                masterStatus.className = `status ${days > 180 ? 'off' : 'on'}`;
            }
        }

        // Auto-lock status
        const autoLockStatus = document.getElementById('auto-lock-status');
        if (autoLockStatus) {
            const time = this.state.settings.autoLockTime || 5;
            const enabled = this.state.settings.autoLock !== false;
            autoLockStatus.textContent = enabled ? `Enabled (${time} minute${time === 1 ? '' : 's'})` : 'Disabled';
            autoLockStatus.className = `status ${enabled ? 'on' : 'off'}`;
        }

        // Breach alerts status
        const breachStatus = document.getElementById('breach-alerts-status');
        if (breachStatus) {
            const enabled = this.state.settings.breachAlerts !== false;
            breachStatus.textContent = enabled ? 'Enabled' : 'Disabled';
            breachStatus.className = `status ${enabled ? 'on' : 'off'}`;
        }

        // 2FA status
        const twoFactorStatus = document.getElementById('two-factor-status');
        const twoFactorButton = document.getElementById('toggle-2fa-btn');
        if (twoFactorStatus && twoFactorButton) {
            const isEnabled = this.state.settings.twoFactorEnabled === true;
            twoFactorStatus.textContent = isEnabled ? 'Enabled' : 'Not enabled';
            twoFactorStatus.className = `status ${isEnabled ? 'on' : 'off'}`;
            twoFactorButton.textContent = isEnabled ? 'Disable' : 'Enable';
            twoFactorButton.className = isEnabled ? 'btn btn-danger' : 'btn btn-primary';
        }

        // Health check status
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

        // Backup status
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
                    <div class="form-group">
                        <div class="password-strength">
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
        const issuer = 'SecurePass';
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
                    <p>Scan the QR code below with Google Authenticator, Authy, 1Password, or any RFC 6238 authenticator app.</p>
                    <div style="text-align: center; margin: 18px 0;">
                        <div id="qrcode-container" style="display: inline-block; background-color: white; padding: 12px; border-radius: 10px;"></div>
                        <div style="margin-top: 12px; font-size: 12px; color: var(--gray); word-break: break-all;">
                            <strong>Manual entry key:</strong> <code>${this.escapeHTML(secret)}</code>
                        </div>
                    </div>
                    <div class="form-group">
                        <label for="verification-code">Enter 6-digit Verification Code</label>
                        <input type="text" id="verification-code" inputmode="numeric" placeholder="000000" maxlength="6" style="text-align: center; font-size: 20px; letter-spacing: 4px;">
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
                    <p>Store these single-use recovery codes safely. If you lose access to your authenticator app, you can enter one of these codes to unlock your vault.</p>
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

        modal.querySelector('#copy-recovery-codes').addEventListener('click', () => {
            this.copyToClipboard(codes.join('\n'), true);
        });
        modal.querySelectorAll('.close-modal').forEach(btn => {
            btn.addEventListener('click', () => modal.remove());
        });
    }

    async disable2FA() {
        if (!window.confirm('Are you sure you want to disable two-factor authentication?')) {
            return;
        }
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
                    <p>Enter the 6-digit code from your authenticator app or a recovery code (XXXX-XXXX).</p>
                    <div class="form-group" style="margin-top: 14px;">
                        <label for="login-2fa-code">Verification / Recovery Code</label>
                        <input type="text" id="login-2fa-code" placeholder="000000 or XXXX-XXXX" maxlength="12" style="text-align: center; font-size: 18px; letter-spacing: 2px;">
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
                    callback(true);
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
                    callback(true);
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
                callback(false);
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
            <div class="password-item" data-jump="weak">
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
        this.downloadFile(JSON.stringify(wrapper, null, 2), `securepass_backup_${dateTag}.securepass.json`, 'application/json');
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
            settings: this.state.settings
        };
        const dateTag = new Date().toISOString().split('T')[0];
        this.downloadFile(JSON.stringify(exportData, null, 2), `securepass_backup_${dateTag}.json`, 'application/json');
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
        this.downloadFile(rows.join('\r\n'), `securepass_backup_${dateTag}.csv`, 'text/csv;charset=utf-8');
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
                                const backupPass = window.prompt('Enter the master password used to encrypt this backup:');
                                if (!backupPass) return;
                                const res = await CryptoVault.decrypt(payloadStr, backupPass);
                                decryptedObj = JSON.parse(res.data);
                            }
                            importedPasswords = decryptedObj.passwords || [];
                            importedSettings = decryptedObj.settings || null;
                        } else if (parsed && Array.isArray(parsed.passwords)) {
                            importedPasswords = parsed.passwords;
                            importedSettings = parsed.settings || null;
                        } else {
                            this.showNotification('Invalid import file format', 'error');
                            return;
                        }
                    }

                    if (!Array.isArray(importedPasswords) || importedPasswords.length === 0) {
                        this.showNotification('No valid passwords found in file', 'error');
                        return;
                    }

                    if (!window.confirm(`Import ${importedPasswords.length} passwords? This will merge with your existing vault.`)) {
                        return;
                    }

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

                    if (importedSettings && typeof importedSettings === 'object') {
                        this.state.settings = { ...this.state.settings, ...importedSettings };
                    }

                    await this.saveVault();
                    this.loadPasswords();
                    this.updateDashboard();
                    this.refreshSecurityReport();
                    this.showNotification(`Successfully imported ${importedCount} passwords`, 'success');
                } catch (error) {
                    console.error('Import failed:', error);
                    this.showNotification('Failed to import data. Verify file format or password.', 'error');
                }
            };
            reader.readAsText(file);
        });

        input.click();
    }

    deleteAccount() {
        if (!window.confirm('Are you sure you want to delete your account? This action cannot be undone.')) {
            return;
        }
        if (!window.confirm('This will permanently erase all your encrypted passwords and settings. Continue?')) {
            return;
        }

        localStorage.removeItem('securepass_user');
        localStorage.removeItem('securepass_vault');
        localStorage.removeItem('securepass_last_health_check');
        // Mark demo initialized so demo doesn't silently recreate itself right away unless desired;
        // actually clearing demo flag lets fresh visitors start on Register or Demo cleanly.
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
        const savedTheme = this.state.settings.theme || 'dark';
        this.applyTheme(savedTheme);

        const themeSelect = document.getElementById('theme-select');
        if (themeSelect) {
            themeSelect.value = savedTheme;
            themeSelect.addEventListener('change', (e) => {
                this.changeTheme(e.target.value);
            });
        }

        if (this.mediaQuery && this.mediaQuery.addEventListener) {
            this.mediaQuery.addEventListener('change', (e) => {
                if (this.state.settings.theme === 'auto') {
                    this.applyTheme('auto');
                }
            });
        }
    }

    applyTheme(theme) {
        const body = document.body;
        body.classList.remove('light-theme');

        if (theme === 'light') {
            body.classList.add('light-theme');
        } else if (theme === 'auto') {
            const prefersDark = this.mediaQuery ? this.mediaQuery.matches : true;
            if (!prefersDark) {
                body.classList.add('light-theme');
            }
        }
    }

    changeTheme(newTheme) {
        this.state.settings.theme = newTheme;
        this.saveVault();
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
            this.generatePassword();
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
                <p style="margin-bottom: 12px;">SecurePass is a local, client-side password manager. Your master password and vault encryption keys never leave your device.</p>
                <p style="color: var(--gray);">Because SecurePass uses zero-knowledge client-side AES-256-GCM encryption, lost master passwords cannot be recovered by any server. Maintain encrypted backups of your vault regularly.</p>
            `;
        } else {
            title.textContent = 'Privacy Policy';
            body.innerHTML = `
                <p style="margin-bottom: 12px;">All vault items are encrypted locally in your browser using PBKDF2-SHA256 (210,000 iterations) and AES-256-GCM before being stored in browser storage.</p>
                <p style="color: var(--gray);">No passwords or personal data are transmitted to external servers. Optional online breach checks use k-anonymity (sending only the first 5 characters of a SHA-1 hash) and can be disabled anytime in Settings.</p>
            `;
        }
        modal.classList.add('active');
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

            const demoVault = {
                passwords: demoPasswords,
                settings: {
                    theme: 'dark',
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
