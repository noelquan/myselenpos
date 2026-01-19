import React, { useState, useEffect } from 'react';

// NOTE: Claude's preview environment often doesn't have third-party icon libraries installed.
// To avoid a blank preview caused by an import error (e.g. "lucide-react"), we provide
// lightweight in-file icon stubs with the same component names.
const IconSpan = ({ label, size = 24, className = '' }) => (
  <span
    aria-hidden="true"
    className={className}
    style={{
      display: 'inline-flex',
      width: size,
      height: size,
      alignItems: 'center',
      justifyContent: 'center',
      fontSize: Math.max(12, Math.round(size * 0.8)),
      lineHeight: 1,
      userSelect: 'none',
    }}
  >
    {label}
  </span>
);

const X = (p) => <IconSpan label="×" {...p} />;
const Calendar = (p) => <IconSpan label="📅" {...p} />;
const Edit2 = (p) => <IconSpan label="✎" {...p} />;
const Trash2 = (p) => <IconSpan label="🗑" {...p} />;
const Save = (p) => <IconSpan label="💾" {...p} />;
const Receipt = (p) => <IconSpan label="🧾" {...p} />;
const FileText = (p) => <IconSpan label="📄" {...p} />;
const List = (p) => <IconSpan label="≡" {...p} />;
const Package = (p) => <IconSpan label="📦" {...p} />;
const Settings = (p) => <IconSpan label="⚙" {...p} />;
const Sun = (p) => <IconSpan label="☀" {...p} />;
const Moon = (p) => <IconSpan label="🌙" {...p} />;

// Storage adapter with automatic fallback to localStorage
let storageBackend = null;

const testStorage = async () => {
  if (storageBackend) return storageBackend;
  
  // Try window.storage first
  if (typeof window !== 'undefined' && window.storage) {
    try {
      await window.storage.get('__test__');
      console.log('Using window.storage');
      storageBackend = 'window';
      return 'window';
    } catch (e) {
      console.log('window.storage failed, falling back to localStorage:', e.message);
    }
  }
  
  // Fall back to localStorage
  console.log('Using localStorage');
  storageBackend = 'local';
  return 'local';
};

const storage = {
  async get(key) {
    const backend = await testStorage();
    
    if (backend === 'window') {
      try {
        return await window.storage.get(key);
      } catch (e) {
        console.log('window.storage.get failed, switching to localStorage');
        storageBackend = 'local';
      }
    }
    
    // localStorage fallback
    try {
      const v = window.localStorage.getItem(key);
      return v === null ? null : { value: v };
    } catch {
      return null;
    }
  },
  
  async set(key, value) {
    const backend = await testStorage();
    
    if (backend === 'window') {
      try {
        return await window.storage.set(key, value);
      } catch (e) {
        console.log('window.storage.set failed, switching to localStorage');
        storageBackend = 'local';
      }
    }
    
    // localStorage fallback
    try {
      window.localStorage.setItem(key, value);
      return { key, value };
    } catch (e) {
      console.error('localStorage.setItem failed:', e);
      return null;
    }
  },
  
  async delete(key) {
    const backend = await testStorage();
    
    if (backend === 'window') {
      try {
        return await window.storage.delete(key);
      } catch (e) {
        console.log('window.storage.delete failed, switching to localStorage');
        storageBackend = 'local';
      }
    }
    
    // localStorage fallback
    try {
      window.localStorage.removeItem(key);
      return { key, deleted: true };
    } catch (e) {
      console.error('localStorage.removeItem failed:', e);
      return null;
    }
  },
  
  async list(prefix) {
    const backend = await testStorage();
    
    if (backend === 'window') {
      try {
        return await window.storage.list(prefix);
      } catch (e) {
        console.log('window.storage.list failed, switching to localStorage');
        storageBackend = 'local';
      }
    }
    
    // localStorage fallback
    try {
      const keys = [];
      for (let i = 0; i < window.localStorage.length; i++) {
        const k = window.localStorage.key(i);
        if (k && k.startsWith(prefix)) keys.push(k);
      }
      return { keys };
    } catch {
      return { keys: [] };
    }
  }
};


// ===================== LICENSING (Offline key + 14-day trial) =====================
// Key format: MYS1.<payload_b64url>.<sig_b64url>
// Signature: HMAC-SHA256(message = payload_b64url, key = APP_LICENSE_SECRET)
// NOTE: This is intentionally "good enough" for offline licensing. A determined person can bypass.

// v2 Short Keys (optional; supported alongside v1 long keys)
// Format displayed to user: XXXX-XXXX-XXXX-XXXX (16 chars total; hyphens optional)
// Internal layout (16 chars, no hyphens):
//   [0]   version: '2'
//   [1]   plan: M / A / L / T
//   [2..7] expiryDaysBase36 (6 chars). For lifetime, we still allow any value but treat plan 'L' as non-expiring.
//   [8..11] randomBase36 (4 chars)
//   [12..15] checksumBase36 (4 chars) derived from HMAC-SHA256(secret, message)
// Message binds the key to the account name hash to discourage re-use across accounts.

const LICENSE_PREFIX = 'MYS1';
const LICENSE_APP_ID = 'myselen-pos';
const TRIAL_DAYS = 14;

// Change this before distributing. Keep it private.
// You MUST also use the same secret in your licence generator script.
const APP_LICENSE_SECRET = 'CHANGE_ME_TO_A_LONG_RANDOM_SECRET';

const normalizeAccountName = (name) => String(name || '').trim().toLowerCase().replace(/\s+/g, ' ');

// Account name rules: only lowercase a-z and 0-9, max length 15
const sanitizeAccountName = (value) => String(value || '')
  .toLowerCase()
  .replace(/[^a-z0-9]/g, '')
  .slice(0, 15);

// PIN rules: exactly 4 digits
const sanitizePin = (value) => String(value || '')
  .replace(/[^0-9]/g, '')
  .slice(0, 4);

const isValidAccountName = (value) => /^[a-z0-9]{1,15}$/.test(String(value || ''));
const isValidPin = (value) => /^\d{4}$/.test(String(value || ''));

const bytesToHex = (bytes) => Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');

const base64UrlEncodeBytes = (bytes) => {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = btoa(bin);
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};

const base64UrlDecodeToBytes = (b64url) => {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(b64 + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
};

const base64UrlEncodeString = (str) => base64UrlEncodeBytes(new TextEncoder().encode(str));
const base64UrlDecodeToString = (b64url) => new TextDecoder().decode(base64UrlDecodeToBytes(b64url));

const sha256Hex = async (str) => {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
};

const hmacSha256B64Url = async (messageStr, secretStr) => {
  const keyData = new TextEncoder().encode(secretStr);
  const key = await crypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(messageStr));
  return base64UrlEncodeBytes(new Uint8Array(sig));
};

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}

// ---- Short key helpers (v2) ----
const SHORT_KEY_VERSION = '2';
const SHORT_KEY_LEN = 16;
const SHORT_KEY_RE = /^[A-Za-z0-9]{4}(-?[A-Za-z0-9]{4}){3}$/;
const SHORT_EPOCH_MS = Date.UTC(2020, 0, 1); // 2020-01-01

const normalizeShortKey = (k) => String(k || '')
  .toUpperCase()
  .replace(/[^A-Z0-9]/g, '')
  .slice(0, SHORT_KEY_LEN);

const formatShortKey = (k) => {
  const s = normalizeShortKey(k);
  return s.match(/.{1,4}/g)?.join('-') || s;
};

const base36Pad = (num, len) => {
  const n = (num >>> 0);
  return n.toString(36).toUpperCase().padStart(len, '0').slice(-len);
};

const parseBase36 = (str) => {
  const n = parseInt(String(str || ''), 36);
  return Number.isFinite(n) ? n : null;
};

const nowDays = () => Math.floor(Date.now() / (24 * 60 * 60 * 1000));
const daysFromEpoch = (unixSec) => Math.floor((unixSec * 1000 - SHORT_EPOCH_MS) / (24 * 60 * 60 * 1000));
const unixSecFromEpochDays = (d) => Math.floor((SHORT_EPOCH_MS + d * 24 * 60 * 60 * 1000) / 1000);

const hmacSha256Bytes = async (messageStr, secretStr) => {
  const keyData = new TextEncoder().encode(secretStr);
  const key = await crypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(messageStr));
  return new Uint8Array(sig);
};

const shortKeyChecksum4 = async (messageStr, secretStr) => {
  // 4 base36 chars (~21 bits): simple, phone-friendly, "good enough".
  const b = await hmacSha256Bytes(messageStr, secretStr);
  const n = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  const mod = 36 ** 4;
  return base36Pad(n % mod, 4);
};

const verifyShortLicenseKey = async (licenseKey, accountName) => {
  try {
    const raw = String(licenseKey || '').trim();
    if (!SHORT_KEY_RE.test(raw)) return { ok: false, reason: 'Invalid short key format' };

    const k = normalizeShortKey(raw);
    if (k.length !== SHORT_KEY_LEN) return { ok: false, reason: 'Invalid short key length' };
    if (k[0] !== SHORT_KEY_VERSION) return { ok: false, reason: 'Unsupported short key version' };

    const planCode = k[1];
    if (!['M', 'A', 'L', 'T'].includes(planCode)) return { ok: false, reason: 'Invalid plan code' };

    const expDaysStr = k.slice(2, 8); // 6 chars base36
    const rndStr = k.slice(8, 12);
    const sigStr = k.slice(12, 16);

    const accountHash = await sha256Hex(normalizeAccountName(accountName));
    const message = `v2|${LICENSE_APP_ID}|${planCode}|${expDaysStr}|${rndStr}|${accountHash}`;
    const expectedSig = await shortKeyChecksum4(message, APP_LICENSE_SECRET);
    if (!timingSafeEqual(expectedSig, sigStr)) return { ok: false, reason: 'Invalid key checksum' };

    // expiry
    let expiresAtSec = null;
    let expired = false;
    if (planCode !== 'L') {
      const expDays = parseBase36(expDaysStr);
      if (expDays === null) return { ok: false, reason: 'Invalid expiry encoding' };
      expiresAtSec = unixSecFromEpochDays(expDays);
      expired = nowDays() > expDays;
    }

    const plan = planCode === 'M' ? 'monthly' : planCode === 'A' ? 'annual' : planCode === 'L' ? 'lifetime' : 'trial';
    const payload = {
      v: 2,
      app: LICENSE_APP_ID,
      plan,
      issued_at: null,
      expires_at: expiresAtSec,
      account_hash: accountHash,
      features: ['edit', 'export'],
      key_format: 'short'
    };

    return { ok: true, payload, expired };
  } catch (e) {
    return { ok: false, reason: 'Failed to validate short key' };
  }
};

const nowSec = () => Math.floor(Date.now() / 1000);

const makeLicensePayload = async ({ accountName, plan, expiresAtSec, features }) => {
  return {
    v: 1,
    app: LICENSE_APP_ID,
    plan,
    issued_at: nowSec(),
    expires_at: expiresAtSec, // number or null
    account_hash: await sha256Hex(normalizeAccountName(accountName)),
    features: features || ['edit', 'export'],
    nonce: Math.random().toString(16).slice(2, 10)
  };
};

const buildLicenseKeyFromPayload = async (payload) => {
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = base64UrlEncodeString(payloadJson);
  const sigB64 = await hmacSha256B64Url(payloadB64, APP_LICENSE_SECRET);
  return `${LICENSE_PREFIX}.${payloadB64}.${sigB64}`;
};

const verifyLongLicenseKey = async (licenseKey, accountName) => {
  try {
    const key = String(licenseKey || '').trim();
    const parts = key.split('.');
    if (parts.length !== 3) return { ok: false, reason: 'Invalid key format' };
    const [prefix, payloadB64, sigB64] = parts;
    if (prefix !== LICENSE_PREFIX) return { ok: false, reason: 'Invalid key prefix' };

    const expectedSig = await hmacSha256B64Url(payloadB64, APP_LICENSE_SECRET);
    if (!timingSafeEqual(expectedSig, sigB64)) return { ok: false, reason: 'Invalid signature' };

    const payloadJson = base64UrlDecodeToString(payloadB64);
    const payload = JSON.parse(payloadJson);

    if (payload.v !== 1) return { ok: false, reason: 'Unsupported key version' };
    if (payload.app !== LICENSE_APP_ID) return { ok: false, reason: 'Wrong app key' };

    const expectedHash = await sha256Hex(normalizeAccountName(accountName));
    if (payload.account_hash !== expectedHash) return { ok: false, reason: 'Key does not match this account name' };

    const t = nowSec();
    const expired = (payload.expires_at !== null && typeof payload.expires_at === 'number' && t > payload.expires_at);

    return { ok: true, payload, expired };
  } catch (e) {
    return { ok: false, reason: 'Failed to validate long key' };
  }
};

const verifyLicenseKey = async (licenseKey, accountName) => {
  const key = String(licenseKey || '').trim();
  // Auto-detect short key (XXXX-XXXX-XXXX-XXXX)
  if (SHORT_KEY_RE.test(key) || normalizeShortKey(key).length === SHORT_KEY_LEN) {
    const res = await verifyShortLicenseKey(key, accountName);
    if (res.ok) return res;
    // If it looked like a short key but failed, return the short failure reason.
    if (SHORT_KEY_RE.test(key)) return res;
  }
  // Fallback to legacy long key format
  return verifyLongLicenseKey(key, accountName);
};

const makeTrialLicenseKey = async (accountName) => {
  const expiresAt = nowSec() + TRIAL_DAYS * 24 * 60 * 60;
  const payload = await makeLicensePayload({
    accountName,
    plan: 'trial',
    expiresAtSec: expiresAt,
    features: ['edit', 'export']
  });
  return buildLicenseKeyFromPayload(payload);
};


export default function App() {
  // ========== AUTHENTICATION STATE ==========
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [currentUser, setCurrentUser] = useState(null); // { id, email, name, role }
  const [currentAccount, setCurrentAccount] = useState(null); // { id, accountName }
  const [showLogin, setShowLogin] = useState(true);
  const [showRegister, setShowRegister] = useState(false);
  const [showUserManager, setShowUserManager] = useState(false);
  
  // Login/Register form state
  const [loginAccountName, setLoginAccountName] = useState('');
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  // Used to show errors in Claude preview (alerts are sometimes blocked)
  const [authMessage, setAuthMessage] = useState('');
  const [registerAccountName, setRegisterAccountName] = useState('');
  const [registerOwnerName, setRegisterOwnerName] = useState('');
  const [registerOwnerEmail, setRegisterOwnerEmail] = useState('');
  const [registerOwnerPassword, setRegisterOwnerPassword] = useState('');
  const [registerLicenseKey, setRegisterLicenseKey] = useState('');
  const [licenseInfo, setLicenseInfo] = useState(null);
  const [canEdit, setCanEdit] = useState(true);
  const [renewLicenseKey, setRenewLicenseKey] = useState('');
  
  // User management state
  const [accountUsers, setAccountUsers] = useState([]);
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState('user');
  const [editingUser, setEditingUser] = useState(null);
  const [showDeleteUserModal, setShowDeleteUserModal] = useState(false);
  const [userToDelete, setUserToDelete] = useState(null);
  const [showLogoutModal, setShowLogoutModal] = useState(false);
  const [selectedImportFile, setSelectedImportFile] = useState(null);
  const [showImportConfirmModal, setShowImportConfirmModal] = useState(false);
  const [showNoFileModal, setShowNoFileModal] = useState(false);
  
  // ========== EXISTING STATE (PRESERVED) ==========
  const [items, setItems] = useState([]);
  const [transactions, setTransactions] = useState([]);
  const [showPOS, setShowPOS] = useState(false);
  const [showDebtors, setShowDebtors] = useState(false);
  const [showItemManager, setShowItemManager] = useState(false);
  const [showCalendar, setShowCalendar] = useState(false);
  const [showTransactions, setShowTransactions] = useState(false);
  const [showReceiptsView, setShowReceiptsView] = useState(false);
  const [showInvoicesView, setShowInvoicesView] = useState(false);
  const [selectedDate, setSelectedDate] = useState(null);
  const [calendarMonth, setCalendarMonth] = useState(new Date());
  const [viewingTransaction, setViewingTransaction] = useState(null);
  const [editingTransaction, setEditingTransaction] = useState(null);
  const [showReceipt, setShowReceipt] = useState(false);
  const [showInvoice, setShowInvoice] = useState(false);
  const [selectedCustomer, setSelectedCustomer] = useState(null);
  const [showPaymentModal, setShowPaymentModal] = useState(false);
  const [paymentAmount, setPaymentAmount] = useState('');
  const [payments, setPayments] = useState([]);
  const [viewingPayment, setViewingPayment] = useState(null);
  const [editingPayment, setEditingPayment] = useState(null);
  const [showPaymentAck, setShowPaymentAck] = useState(false);
  const [debtFilter, setDebtFilter] = useState('all'); // 'all', 'outstanding', 'paid'
  const [sortField, setSortField] = useState('outstanding'); // 'name', 'invoices', 'totalAmount', 'totalPaid', 'outstanding'
  const [sortDirection, setSortDirection] = useState('desc'); // 'asc' or 'desc'
  const [transactionView, setTransactionView] = useState('cash-all'); // 'cash', 'credit', 'sales', 'cash-all', 'all'
  
  // Shop management
  const [shops, setShops] = useState([]);
  const [currentShop, setCurrentShop] = useState(null);
  const [showShopManager, setShowShopManager] = useState(false);
  const [newShopName, setNewShopName] = useState('');
  const [showBank, setShowBank] = useState(false);
  const [showRenameModal, setShowRenameModal] = useState(false);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [shopToRename, setShopToRename] = useState(null);
  const [shopToDelete, setShopToDelete] = useState(null);
  const [renameValue, setRenameValue] = useState('');
  
  // New item form
  const [newItem, setNewItem] = useState({ name: '', price: '', category: '', color: '#6366f1' });
  const [editingItem, setEditingItem] = useState(null);
  const [deletingItemId, setDeletingItemId] = useState(null);
  const [categoryFilter, setCategoryFilter] = useState('all');
  
  // Current sale
  const [currentSale, setCurrentSale] = useState([]);
  const [paymentMethod, setPaymentMethod] = useState('cash');
  const [customerName, setCustomerName] = useState('');
  const [showQuickItem, setShowQuickItem] = useState(false);
  const [quickItem, setQuickItem] = useState({ name: '', price: '', quantity: 1 });
  const [showCashModal, setShowCashModal] = useState(false);
  const [cashTransaction, setCashTransaction] = useState({ type: 'out', reason: '', amount: '' });
  const [isProcessing, setIsProcessing] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [darkMode, setDarkMode] = useState(false);

  const isOwner = currentUser?.role === 'owner';

  const blockIfReadOnly = (actionLabel = 'This action') => {
    if (canEdit) return false;
    alert(`${actionLabel} is disabled because your licence is expired or inactive. Renew to continue.`);
    return true;
  };

  const refreshLicenseForAccount = async (accountId, accountName) => {
    try {
      const licRes = await storage.get(`${accountId}-license`);
      if (!licRes) {
        setLicenseInfo({ ok: false, reason: 'No licence found' });
        setCanEdit(false);
        return;
      }
      const check = await verifyLicenseKey(licRes.value, accountName);
      setLicenseInfo(check);
      setCanEdit(Boolean(check.ok && !check.expired));
    } catch (e) {
      setLicenseInfo({ ok: false, reason: 'Licence check failed' });
      setCanEdit(false);
    }
  };

  // Generate receipt/invoice number in format YYMMDDNNNN
  const generateNumber = () => {
    const now = new Date();
    const year = now.getFullYear().toString().slice(-2);
    const month = (now.getMonth() + 1).toString().padStart(2, '0');
    const day = now.getDate().toString().padStart(2, '0');
    const prefix = `${year}${month}${day}`;
    
    // Find today's transactions and get the next sequence number
    const today = now.toDateString();
    const todayTxs = transactions.filter(tx => new Date(tx.timestamp).toDateString() === today);
    const sequence = (todayTxs.length + 1).toString().padStart(4, '0');
    
    return `${prefix}${sequence}`;
  };

  // Load shops when account is set (after login)
  useEffect(() => {
    if (currentAccount && isLoggedIn) {
      loadShops();
    }
  }, [currentAccount, isLoggedIn]);

  // Load shop data when current shop changes
  useEffect(() => {
    if (currentShop) {
      loadShopData();
    }
  }, [currentShop]);

  const loadShops = async () => {
    if (!currentAccount) return;
    
    try {
      const shopsResult = await storage.get(`${currentAccount.id}-shops-list`);
      if (shopsResult) {
        const shopsList = JSON.parse(shopsResult.value);
        setShops(shopsList);
        
        const lastShopResult = await storage.get(`${currentAccount.id}-last-selected-shop`);
        if (lastShopResult) {
          const shop = shopsList.find(s => s.id === lastShopResult.value);
          setCurrentShop(shop || shopsList[0]);
        } else {
          setCurrentShop(shopsList[0]);
        }
      } else {
        // First time - create default shop for this account
        const defaultShop = {
          id: 'shop_' + Date.now(),
          name: 'Main Store',
          createdAt: new Date().toISOString()
        };
        await storage.set(`${currentAccount.id}-shops-list`, JSON.stringify([defaultShop]));
        await storage.set(`${currentAccount.id}-last-selected-shop`, defaultShop.id);
        setShops([defaultShop]);
        setCurrentShop(defaultShop);
      }
    } catch (error) {
      console.log('Error loading shops:', error);
      const defaultShop = {
        id: 'shop_' + Date.now(),
        name: 'Main Store',
        createdAt: new Date().toISOString()
      };
      await storage.set(`${currentAccount.id}-shops-list`, JSON.stringify([defaultShop]));
      await storage.set(`${currentAccount.id}-last-selected-shop`, defaultShop.id);
      setShops([defaultShop]);
      setCurrentShop(defaultShop);
    }
  };

  const loadShopData = async () => {
    if (!currentShop) return;
    
    try {
      // Load items
      const itemsResult = await storage.get(`${currentShop.id}-items`);
      if (itemsResult) {
        setItems(JSON.parse(itemsResult.value));
      } else {
        setItems([]);
      }
      
      // Load transactions
      const txResult = await storage.list(`${currentShop.id}-tx:`);
      if (txResult && txResult.keys) {
        const txs = [];
        for (const key of txResult.keys) {
          const data = await storage.get(key);
          if (data) txs.push(JSON.parse(data.value));
        }
        txs.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
        setTransactions(txs);
      } else {
        setTransactions([]);
      }

      // Load payments
      const paymentResult = await storage.list(`${currentShop.id}-payment:`);
      if (paymentResult && paymentResult.keys) {
        const pmts = [];
        for (const key of paymentResult.keys) {
          const data = await storage.get(key);
          if (data) pmts.push(JSON.parse(data.value));
        }
        pmts.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
        setPayments(pmts);
      } else {
        setPayments([]);
      }
    } catch (error) {
      console.log('Error loading shop data:', error);
      setItems([]);
      setTransactions([]);
      setPayments([]);
    }
  };

  const saveItems = async (newItems) => {
    if (blockIfReadOnly('Saving items')) return;

    if (!currentShop) return;
    
    try {
      console.log('Saving items:', newItems);
      await storage.set(`${currentShop.id}-items`, JSON.stringify(newItems));
      setItems(newItems);
      console.log('Items saved successfully');
    } catch (error) {
      console.error('Error saving items:', error);
      alert('Error saving items: ' + error.message);
    }
  };

  // Shop management functions (account-specific storage)
  const createShop = async () => {
    if (blockIfReadOnly('Creating shop')) return;

    if (!currentAccount) return;
    if (!newShopName.trim()) {
      alert('Please enter a shop name');
      return;
    }
    
    const newShop = {
      id: 'shop_' + Date.now(),
      name: newShopName.trim(),
      createdAt: new Date().toISOString()
    };
    
    const updatedShops = [...shops, newShop];
    await storage.set(`${currentAccount.id}-shops-list`, JSON.stringify(updatedShops));
    setShops(updatedShops);
    setNewShopName('');
    alert(`Shop "${newShop.name}" created successfully!`);
  };

  const switchShop = async (shopId) => {
    if (!currentAccount) return;
    const shop = shops.find(s => s.id === shopId);
    if (shop) {
      await storage.set(`${currentAccount.id}-last-selected-shop`, shopId);
      setCurrentShop(shop);
      setShowPOS(false);
      setShowDebtors(false);
      setShowShopManager(false);
      setShowTransactions(false);
      setShowCalendar(false);
      setShowItemManager(false);
      setShowReceiptsView(false);
      setShowInvoicesView(false);
      setShowBank(false);
      setViewingTransaction(null);
      setViewingPayment(null);
      setSelectedCustomer(null);
    }
  };

  const deleteShop = async (shopId) => {
    if (blockIfReadOnly('Deleting shop')) return;

    if (!currentAccount) return;
    const shop = shops.find(s => s.id === shopId);
    
    try {
      await storage.delete(`${shopId}-items`);
      const txKeys = await storage.list(`${shopId}-tx:`);
      if (txKeys && txKeys.keys) {
        for (const key of txKeys.keys) {
          await storage.delete(key);
        }
      }
      const paymentKeys = await storage.list(`${shopId}-payment:`);
      if (paymentKeys && paymentKeys.keys) {
        for (const key of paymentKeys.keys) {
          await storage.delete(key);
        }
      }
    } catch (error) {
      console.log('Error deleting shop data:', error);
    }
    
    const updatedShops = shops.filter(s => s.id !== shopId);
    await storage.set(`${currentAccount.id}-shops-list`, JSON.stringify(updatedShops));
    setShops(updatedShops);
    
    if (currentShop && shopId === currentShop.id) {
      await switchShop(updatedShops[0].id);
    }
    
    alert(`Shop "${shop.name}" deleted successfully`);
  };

  const renameShop = async (shopId, newName) => {
    if (blockIfReadOnly('Renaming shop')) return;

    if (!currentAccount) return;
    if (!newName.trim()) {
      alert('Please enter a shop name');
      return;
    }
    
    const updatedShops = shops.map(s => 
      s.id === shopId ? { ...s, name: newName.trim() } : s
    );
    await storage.set(`${currentAccount.id}-shops-list`, JSON.stringify(updatedShops));
    setShops(updatedShops);
    
    if (currentShop && currentShop.id === shopId) {
      setCurrentShop({ ...currentShop, name: newName.trim() });
    }
  };

  // ========== AUTHENTICATION FUNCTIONS ==========
  
  // Password hashing helper
  const hashPassword = async (password) => {
    const encoder = new TextEncoder();
    const data = encoder.encode(password);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  };

  const handleRegister = async () => {
    setAuthMessage('');
    console.log('handleRegister called');
    console.log('Form values:', { registerAccountName, registerOwnerName, registerOwnerEmail, registerOwnerPassword });
    
    const accountName = registerAccountName.trim();
    const pin = String(registerOwnerPassword || '');

    if (!accountName || !registerOwnerName.trim() || !registerOwnerEmail.trim() || !pin) {
      const msg = 'Please fill in all fields';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    if (!isValidAccountName(accountName)) {
      const msg = 'Account name must be only lowercase letters (a-z) and numbers (0-9), with a maximum length of 15 characters.';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    if (!isValidPin(pin)) {
      const msg = 'PIN must be exactly 4 numbers (0-9).';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    try {
      console.log('Getting accounts...');
      let accounts = [];
      try {
        const accountsResult = await storage.get('all-accounts');
        if (accountsResult) {
          accounts = JSON.parse(accountsResult.value);
        }
      } catch (e) {
        // Key doesn't exist yet, that's ok - first account
        console.log('No existing accounts (first registration)');
        accounts = [];
      }
      console.log('Existing accounts:', accounts);
      
      if (accounts.find(a => a.accountName.toLowerCase() === registerAccountName.trim().toLowerCase())) {
        const msg = 'Account name already exists. Please choose a different name.';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }

      const accountId = 'acc_' + Date.now();
      const newAccount = {
        id: accountId,
        accountName: accountName,
        createdAt: new Date().toISOString()
      };
      console.log('New account:', newAccount);

      console.log('Hashing password...');
      const passwordHash = await hashPassword(pin);
      console.log('Password hashed');
      
      const userId = 'user_' + Date.now();
      const ownerUser = {
        id: userId,
        accountId: accountId,
        email: registerOwnerEmail.trim().toLowerCase(),
        passwordHash: passwordHash,
        name: registerOwnerName.trim(),
        role: 'owner',
        createdAt: new Date().toISOString()
      };
      console.log('Owner user:', ownerUser);

      accounts.push(newAccount);
      console.log('Saving accounts...');
      await storage.set('all-accounts', JSON.stringify(accounts));
      console.log('Saving users...');
      await storage.set(`${accountId}-users`, JSON.stringify([ownerUser]));

      // ---- Licensing ----
      const accountNameForLicense = accountName;
      const providedKeyRaw = (registerLicenseKey || '').trim();
      const providedKey = SHORT_KEY_RE.test(providedKeyRaw) ? formatShortKey(providedKeyRaw) : providedKeyRaw;
      if (providedKey) {
        const check = await verifyLicenseKey(providedKey, accountNameForLicense);
        if (!check.ok) {
          const msg = 'Licence key is invalid: ' + (check.reason || 'Unknown error');
          setAuthMessage(msg);
      console.log(msg);
          return;
        }
        if (check.expired) {
          const msg = 'This licence key has expired. Please request a new key.';
          setAuthMessage(msg);
      console.log(msg);
          return;
        }
        await storage.set(`${accountId}-license`, providedKey);
      } else {
        // Create a trial license for every new account (unlimited trials)
        const trialKey = await makeTrialLicenseKey(accountNameForLicense);
        await storage.set(`${accountId}-license`, trialKey);
        console.log('Trial license created for new account');
      }

      console.log('Save complete!');

      // Success - redirect to login
      setAuthMessage('');
      setShowRegister(false);
      setShowLogin(true);
      setRegisterAccountName('');
      setRegisterOwnerName('');
      setRegisterOwnerEmail('');
      setRegisterOwnerPassword('');
      setRegisterLicenseKey('');
    } catch (error) {
      console.error('Registration error:', error);
      const msg = 'Error creating account: ' + (error?.message || String(error));
      setAuthMessage(msg);
      console.log(msg);
    }
  };

  const handleLogin = async () => {
    setAuthMessage('');
    const accountName = loginAccountName.trim();
    const pin = String(loginPassword || '');

    if (!accountName || !loginEmail.trim() || !pin) {
      const msg = 'Please fill in all fields';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    if (!isValidAccountName(accountName)) {
      const msg = 'Account name must be only lowercase letters (a-z) and numbers (0-9), with a maximum length of 15 characters.';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    if (!isValidPin(pin)) {
      const msg = 'PIN must be exactly 4 numbers (0-9).';
      setAuthMessage(msg);
      console.log(msg);
      return;
    }

    try {
      let accountsResult;
      try {
        accountsResult = await storage.get('all-accounts');
      } catch (e) {
        const msg = 'No accounts found. Please register first.';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }
      
      if (!accountsResult) {
        const msg = 'No accounts found. Please register first.';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }

      const accounts = JSON.parse(accountsResult.value);
      const account = accounts.find(a => a.accountName === accountName);

      if (!account) {
        const msg = 'Account not found';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }

      let usersResult;
      try {
        usersResult = await storage.get(`${account.id}-users`);
      } catch (e) {
        const msg = 'No users found for this account';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }
      
      if (!usersResult) {
        const msg = 'No users found for this account';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }

      const users = JSON.parse(usersResult.value);
      const passwordHash = await hashPassword(pin);
      const user = users.find(u => 
        u.email.toLowerCase() === loginEmail.trim().toLowerCase() && 
        u.passwordHash === passwordHash
      );

      if (!user) {
        const msg = 'Invalid email or PIN';
        setAuthMessage(msg);
      console.log(msg);
        return;
      }

      setCurrentUser({
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role
      });
      setCurrentAccount({
        id: account.id,
        accountName: account.accountName
      });

      // ---- Licensing ----
      await refreshLicenseForAccount(account.id, account.accountName);

      setIsLoggedIn(true);
      setShowLogin(false);
      setAccountUsers(users);
      
      setLoginAccountName('');
      setLoginEmail('');
      setLoginPassword('');
    } catch (error) {
      console.error('Login error:', error);
      const msg = 'Error logging in: ' + (error?.message || String(error));
      setAuthMessage(msg);
      console.log(msg);
    }
  };

  const handleLogout = () => {
    setShowSettings(false); // Close settings first
    setShowLogoutModal(true);
  };

  const handleImportClick = () => {
    if (!selectedImportFile) {
      setShowNoFileModal(true);
      return;
    }
    setShowImportConfirmModal(true);
  };

  const confirmImport = async () => {
    if (selectedImportFile) {
      await importAccountData(selectedImportFile);
      setSelectedImportFile(null);
      setShowImportConfirmModal(false);
      setShowSettings(false);
    }
  };

  const confirmLogout = () => {
    setIsLoggedIn(false);
    setCurrentUser(null);
    setCurrentAccount(null);
    setShowLogin(true);
    setShowPOS(false);
    setShowDebtors(false);
    setShowBank(false);
    setShowShopManager(false);
    setShowSettings(false);
    setShowUserManager(false);
    setShops([]);
    setCurrentShop(null);
    setAccountUsers([]);
    setShowLogoutModal(false);
  };

  // ========== USER MANAGEMENT (Owner only) ==========
  
  const addUser = async () => {
    if (blockIfReadOnly('Adding user')) return;

    if (!newUserName.trim() || !newUserEmail.trim() || !newUserPassword) {
      alert('Please fill in all fields');
      return;
    }

    const pin = String(newUserPassword || '');
    if (!isValidPin(pin)) {
      alert('PIN must be exactly 4 numbers (0-9).');
      return;
    }

    try {
      if (accountUsers.find(u => u.email.toLowerCase() === newUserEmail.trim().toLowerCase())) {
        alert('A user with this email already exists');
        return;
      }

      const passwordHash = await hashPassword(pin);
      const newUser = {
        id: 'user_' + Date.now(),
        accountId: currentAccount.id,
        email: newUserEmail.trim().toLowerCase(),
        passwordHash: passwordHash,
        name: newUserName.trim(),
        role: newUserRole,
        createdAt: new Date().toISOString()
      };

      const updatedUsers = [...accountUsers, newUser];
      await storage.set(`${currentAccount.id}-users`, JSON.stringify(updatedUsers));
      setAccountUsers(updatedUsers);
      
      setNewUserName('');
      setNewUserEmail('');
      setNewUserPassword('');
      setNewUserRole('user');
      
      alert(`User "${newUser.name}" added successfully!`);
    } catch (error) {
      console.error('Error adding user:', error);
      alert('Error adding user: ' + error.message);
    }
  };

  const updateUser = async (updatedUser) => {
    if (blockIfReadOnly('Updating user')) return;

    try {
      const updatedUsers = accountUsers.map(u => u.id === updatedUser.id ? updatedUser : u);
      await storage.set(`${currentAccount.id}-users`, JSON.stringify(updatedUsers));
      setAccountUsers(updatedUsers);
      setEditingUser(null);
      alert('User updated successfully!');
    } catch (error) {
      console.error('Error updating user:', error);
      alert('Error updating user: ' + error.message);
    }
  };

  const deleteUser = async (userId) => {
    if (blockIfReadOnly('Deleting user')) return;

    if (userId === currentUser.id) {
      alert('You cannot delete your own account');
      return;
    }

    try {
      const updatedUsers = accountUsers.filter(u => u.id !== userId);
      await storage.set(`${currentAccount.id}-users`, JSON.stringify(updatedUsers));
      setAccountUsers(updatedUsers);
      setShowDeleteUserModal(false);
      setUserToDelete(null);
      alert('User deleted successfully');
    } catch (error) {
      console.error('Error deleting user:', error);
      alert('Error deleting user: ' + error.message);
    }
  };

  // ========== BACKUP & RESTORE ==========
  
  const exportAccountData = async () => {
    try {
      const exportData = {
        account: currentAccount,
        users: accountUsers,
        shops: shops,
        settings: { darkMode },
        licenseKey: null,
        items: {},
        transactions: {},
        payments: {},
        exportedAt: new Date().toISOString(),
        version: '1.0'
      };

      try {
        const lic = await storage.get(`${currentAccount.id}-license`);
        if (lic) exportData.licenseKey = lic.value;
      } catch (e) {
        // ignore
      }

      for (const shop of shops) {
        try {
          const itemsResult = await storage.get(`${shop.id}-items`);
          if (itemsResult) {
            exportData.items[shop.id] = JSON.parse(itemsResult.value);
          }
        } catch (e) {
          console.log('No items for shop:', shop.id);
        }

        try {
          const txKeys = await storage.list(`${shop.id}-tx:`);
          if (txKeys && txKeys.keys) {
            exportData.transactions[shop.id] = [];
            for (const key of txKeys.keys) {
              const data = await storage.get(key);
              if (data) exportData.transactions[shop.id].push(JSON.parse(data.value));
            }
          }
        } catch (e) {
          console.log('No transactions for shop:', shop.id);
        }

        try {
          const paymentKeys = await storage.list(`${shop.id}-payment:`);
          if (paymentKeys && paymentKeys.keys) {
            exportData.payments[shop.id] = [];
            for (const key of paymentKeys.keys) {
              const data = await storage.get(key);
              if (data) exportData.payments[shop.id].push(JSON.parse(data.value));
            }
          }
        } catch (e) {
          console.log('No payments for shop:', shop.id);
        }
      }

      const dataStr = JSON.stringify(exportData, null, 2);
      
      // Create a modal to show the export data
      const filename = `myselen-backup-${currentAccount.accountName.replace(/\s+/g, '-')}-${new Date().toISOString().split('T')[0]}.json`;
      
      // Try to download first
      try {
        const blob = new Blob([dataStr], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
        
        alert(`Account data exported successfully as ${filename}!`);
      } catch (downloadError) {
        // If download fails, show the data in an alert/prompt
        console.error('Download failed, showing data instead:', downloadError);
        alert('Download blocked. Copy the data from the console or use the copy button in the next screen.');
        console.log('=== BACKUP DATA (Copy this) ===');
        console.log(dataStr);
        console.log('=== END BACKUP DATA ===');
        
        // Also try to copy to clipboard
        try {
          navigator.clipboard.writeText(dataStr);
          alert('Backup data copied to clipboard! Paste it into a text file and save as .json');
        } catch (clipboardError) {
          alert('Please copy the backup data from the browser console (F12)');
        }
      }
    } catch (error) {
      console.error('Export error:', error);
      alert('Error exporting data: ' + error.message);
    }
  };

  const importAccountData = async (file) => {
    if (blockIfReadOnly('Import')) return;

    try {
      console.log('Import started, reading file...');
      const text = await file.text();
      const importData = JSON.parse(text);
      console.log('Import data parsed:', importData);

      if (!importData.account || !importData.users || !importData.version) {
        alert('Invalid backup file. Missing required data.');
        return;
      }

      console.log('Checking for existing accounts...');
      let accounts = [];
      try {
        const accountsResult = await storage.get('all-accounts');
        if (accountsResult) {
          accounts = JSON.parse(accountsResult.value);
        }
      } catch (e) {
        // No existing accounts, that's ok
        console.log('No existing accounts found');
        accounts = [];
      }
      
      const existingAccount = accounts.find(a => a.id === importData.account.id);
      if (existingAccount) {
        console.log('Account already exists, will overwrite');
        // Account exists - we'll overwrite it
      } else {
        console.log('New account, adding to list');
        accounts.push(importData.account);
        await storage.set('all-accounts', JSON.stringify(accounts));
      }

      console.log('Saving users...');
      await storage.set(`${importData.account.id}-users`, JSON.stringify(importData.users));

      // Restore licence (if present in backup)
      if (importData.licenseKey) {
        await storage.set(`${importData.account.id}-license`, String(importData.licenseKey));
      }
      
      console.log('Saving shops...');
      await storage.set(`${importData.account.id}-shops-list`, JSON.stringify(importData.shops));

      console.log('Saving shop data...');
      for (const shop of importData.shops) {
        if (importData.items[shop.id]) {
          await storage.set(`${shop.id}-items`, JSON.stringify(importData.items[shop.id]));
        }

        if (importData.transactions[shop.id]) {
          for (const tx of importData.transactions[shop.id]) {
            await storage.set(`${shop.id}-tx:${tx.id}`, JSON.stringify(tx));
          }
        }

        if (importData.payments[shop.id]) {
          for (const payment of importData.payments[shop.id]) {
            await storage.set(`${shop.id}-payment:${payment.id}`, JSON.stringify(payment));
          }
        }
      }

      console.log('Import complete!');
      alert(`Account "${importData.account.accountName}" imported successfully! ${existingAccount ? 'Data has been overwritten.' : 'You can now log in.'}`);
      
      // If user is logged in and importing same account, reload the data
      if (currentAccount && currentAccount.id === importData.account.id) {
        console.log('Reloading current account data...');
        setAccountUsers(importData.users);
        setShops(importData.shops);
        if (importData.shops.length > 0) {
          setCurrentShop(importData.shops[0]);
        }
      }
      
    } catch (error) {
      console.error('Import error:', error);
      alert('Error importing data: ' + error.message);
    }
  };

  const addItem = () => {
    if (!newItem.name || !newItem.price) {
      alert('Please enter item name and price');
      return;
    }
    const item = {
      id: Date.now(),
      name: newItem.name,
      price: parseFloat(newItem.price),
      category: newItem.category || 'General',
      color: newItem.color || '#6366f1'
    };
    saveItems([...items, item]);
    setNewItem({ name: '', price: '', category: '', color: '#6366f1' });
  };

  const updateItem = () => {
    if (!editingItem.name || !editingItem.price) {
      alert('Please enter item name and price');
      return;
    }
    const updatedItems = items.map(i => 
      i.id === editingItem.id ? editingItem : i
    );
    saveItems(updatedItems);
    setEditingItem(null);
  };

  const confirmDeleteItem = async (id) => {
    console.log('Confirming delete for id:', id);
    const newItems = items.filter(i => i.id !== id);
    console.log('New items after filter:', newItems);
    await saveItems(newItems);
    setDeletingItemId(null);
  };

  // CSV Generation and Display Functions
  const [showCSVModal, setShowCSVModal] = useState(false);
  const [csvContent, setCSVContent] = useState('');
  const [csvFilename, setCSVFilename] = useState('');

  const generateCSV = (data) => {
    return data.map(row => row.join(',')).join('\n');
  };

  const copyCSVToClipboard = () => {
    navigator.clipboard.writeText(csvContent).then(() => {
      alert('CSV copied to clipboard! You can paste it into Excel or any text editor.');
    }).catch(() => {
      alert('Failed to copy. Please manually select and copy the text.');
    });
  };

  const showReceiptsCSV = () => {
    const receipts = transactions.filter(tx => tx.paymentMethod === 'cash');
    const csvData = [
      ['Receipt #', 'Date', 'Time', 'Customer Name', 'Item', 'Quantity', 'Price', 'Subtotal', 'Total', 'Status']
    ];
    
    receipts.forEach(tx => {
      const date = new Date(tx.timestamp);
      const dateStr = date.toLocaleDateString();
      const timeStr = date.toLocaleTimeString();
      const status = tx.cancelled ? 'CANCELLED' : 'COMPLETED';
      
      tx.items.forEach((item, idx) => {
        csvData.push([
          tx.receiptNumber || '',
          dateStr,
          timeStr,
          tx.customerName || '',
          item.name,
          item.quantity,
          item.price.toFixed(2),
          item.subtotal.toFixed(2),
          idx === 0 ? tx.total.toFixed(2) : '',
          idx === 0 ? status : ''
        ]);
      });
    });
    
    setCSVContent(generateCSV(csvData));
    setCSVFilename(`receipts_${new Date().toISOString().slice(0, 10)}.csv`);
    setShowCSVModal(true);
  };

  const showInvoicesCSV = () => {
    const invoices = transactions.filter(tx => tx.paymentMethod === 'credit');
    const csvData = [
      ['Invoice #', 'Date', 'Time', 'Customer Name', 'Item', 'Quantity', 'Price', 'Subtotal', 'Total', 'Status']
    ];
    
    invoices.forEach(tx => {
      const date = new Date(tx.timestamp);
      const dateStr = date.toLocaleDateString();
      const timeStr = date.toLocaleTimeString();
      const status = tx.cancelled ? 'CANCELLED' : 'PENDING';
      
      tx.items.forEach((item, idx) => {
        csvData.push([
          tx.invoiceNumber || '',
          dateStr,
          timeStr,
          tx.customerName || '',
          item.name,
          item.quantity,
          item.price.toFixed(2),
          item.subtotal.toFixed(2),
          idx === 0 ? tx.total.toFixed(2) : '',
          idx === 0 ? status : ''
        ]);
      });
    });
    
    setCSVContent(generateCSV(csvData));
    setCSVFilename(`invoices_${new Date().toISOString().slice(0, 10)}.csv`);
    setShowCSVModal(true);
  };

  const showTransactionsCSV = () => {
    const displayTxs = selectedDate ? getDateTransactions(selectedDate) : transactions;
    const csvData = [
      ['Date', 'Time', 'Payment Method', 'Customer Name', 'Item', 'Quantity', 'Price', 'Subtotal', 'Total', 'Receipt/Invoice #', 'Status']
    ];
    
    displayTxs.forEach(tx => {
      const date = new Date(tx.timestamp);
      const dateStr = date.toLocaleDateString();
      const timeStr = date.toLocaleTimeString();
      const status = tx.cancelled ? 'CANCELLED' : 'COMPLETED';
      const number = tx.receiptNumber || tx.invoiceNumber || '';
      
      tx.items.forEach((item, idx) => {
        csvData.push([
          dateStr,
          timeStr,
          tx.paymentMethod.toUpperCase(),
          tx.customerName || '',
          item.name,
          item.quantity,
          item.price.toFixed(2),
          item.subtotal.toFixed(2),
          idx === 0 ? tx.total.toFixed(2) : '',
          idx === 0 ? number : '',
          idx === 0 ? status : ''
        ]);
      });
    });
    
    const dateLabel = selectedDate ? selectedDate.toISOString().slice(0, 10) : 'all';
    setCSVContent(generateCSV(csvData));
    setCSVFilename(`transactions_${dateLabel}.csv`);
    setShowCSVModal(true);
  };

  const exportTransactionsPDF = () => {
    const displayTxs = selectedDate ? getDateTransactions(selectedDate) : transactions;
    const dailySummary = getDailySummary(displayTxs, transactionView);
    
    // Calculate totals
    const cashSales = displayTxs.filter(tx => !tx.cancelled && tx.paymentMethod === 'cash' && !tx.isCashTransaction).reduce((sum, tx) => sum + tx.total, 0);
    const creditSales = displayTxs.filter(tx => !tx.cancelled && tx.paymentMethod === 'credit').reduce((sum, tx) => sum + tx.total, 0);
    const cashIn = displayTxs.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'in').reduce((sum, tx) => sum + tx.total, 0);
    const cashOut = displayTxs.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'out').reduce((sum, tx) => sum + Math.abs(tx.total), 0);
    const totalSales = cashSales + creditSales;
    const cashBalance = cashSales + cashIn - cashOut;
    
    const dateLabel = selectedDate 
      ? selectedDate.toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })
      : 'All Transactions';
    
    // Generate table rows
    const tableRows = dailySummary.map(row => {
      const dateCell = row.itemIndex === 0 ? `<td rowspan="${row.totalItems}">${new Date(row.timestamp).toLocaleDateString()}</td>` : '';
      const timeCell = row.itemIndex === 0 ? `<td rowspan="${row.totalItems}">${new Date(row.timestamp).toLocaleTimeString()}</td>` : '';
      const balanceCell = row.itemIndex === 0 ? `<td rowspan="${row.totalItems}"><strong>${row.runningBalance !== null ? '$' + row.runningBalance.toFixed(2) : '-'}</strong></td>` : '';
      const rowClass = row.cancelled ? 'cancelled' : row.paymentMethod === 'credit' ? 'credit' : '';
      const itemLabel = row.cancelled ? ' [CANCELLED]' : (row.paymentMethod === 'credit' && !row.cancelled ? ' [CREDIT]' : '');
      
      return `<tr class="${rowClass}">
        ${dateCell}
        ${timeCell}
        <td>${row.item.name}${itemLabel}</td>
        <td>${row.item.quantity}</td>
        <td>$${row.item.subtotal.toFixed(2)}</td>
        ${balanceCell}
      </tr>`;
    }).join('');
    
    // Create printable HTML
    const htmlContent = `<!DOCTYPE html>
<html>
<head>
  <title>Transactions Report - ${dateLabel}</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; }
    h1 { color: #4F46E5; }
    .summary { display: grid; grid-template-columns: repeat(3, 1fr); gap: 15px; margin: 20px 0; }
    .summary-box { border: 1px solid #ddd; padding: 10px; border-radius: 5px; }
    .summary-label { font-size: 12px; color: #666; }
    .summary-value { font-size: 20px; font-weight: bold; margin-top: 5px; }
    table { width: 100%; border-collapse: collapse; margin-top: 20px; font-size: 12px; }
    th { background-color: #4F46E5; color: white; padding: 8px; text-align: left; }
    td { padding: 6px; border-bottom: 1px solid #ddd; }
    tr:nth-child(even) { background-color: #f9f9f9; }
    .cancelled { background-color: #fee; text-decoration: line-through; }
    .credit { background-color: #fff3e0; }
    .print-btn { margin: 10px 0; padding: 10px 20px; background: #4F46E5; color: white; border: none; cursor: pointer; border-radius: 5px; }
    @media print {
      .print-btn { display: none; }
    }
  </style>
</head>
<body>
  <button class="print-btn" onclick="window.print()">🖨️ Print / Save as PDF</button>
  <h1>My Selen - Transactions Report</h1>
  <p><strong>Period:</strong> ${dateLabel}</p>
  <p><strong>Generated:</strong> ${new Date().toLocaleString()}</p>
  
  <div class="summary">
    <div class="summary-box">
      <div class="summary-label">Total Sales</div>
      <div class="summary-value">$${totalSales.toFixed(2)}</div>
    </div>
    <div class="summary-box">
      <div class="summary-label">Cash Balance</div>
      <div class="summary-value" style="color: #059669;">$${cashBalance.toFixed(2)}</div>
    </div>
    <div class="summary-box">
      <div class="summary-label">Cash Sales</div>
      <div class="summary-value" style="color: #2563eb;">$${cashSales.toFixed(2)}</div>
    </div>
    <div class="summary-box">
      <div class="summary-label">Credit Sales</div>
      <div class="summary-value" style="color: #ea580c;">$${creditSales.toFixed(2)}</div>
    </div>
    <div class="summary-box">
      <div class="summary-label">Cash In</div>
      <div class="summary-value" style="color: #16a34a;">$${cashIn.toFixed(2)}</div>
    </div>
    <div class="summary-box">
      <div class="summary-label">Cash Out</div>
      <div class="summary-value" style="color: #dc2626;">$${cashOut.toFixed(2)}</div>
    </div>
  </div>
  
  <table>
    <thead>
      <tr>
        <th>DATE</th>
        <th>TIME</th>
        <th>ITEM</th>
        <th>QTY</th>
        <th>COST</th>
        <th>BAL</th>
      </tr>
    </thead>
    <tbody>
      ${tableRows}
    </tbody>
  </table>
</body>
</html>`;
    
    try {
      const printWindow = window.open('', '_blank');
      if (printWindow) {
        printWindow.document.write(htmlContent);
        printWindow.document.close();
      } else {
        alert('Please allow pop-ups to export PDF');
      }
    } catch (error) {
      console.error('Error opening PDF:', error);
      alert('Error opening PDF export. Please check your browser settings.');
    }
  };

  const addToSale = (item) => {
    const existing = currentSale.find(i => i.id === item.id);
    if (existing) {
      setCurrentSale(currentSale.map(i => 
        i.id === item.id ? { ...i, quantity: i.quantity + 1 } : i
      ));
    } else {
      setCurrentSale([...currentSale, { ...item, quantity: 1 }]);
    }
  };

  const addQuickItemToSale = () => {
    if (!quickItem.name || !quickItem.price || !quickItem.quantity) {
      alert('Please fill in all fields');
      return;
    }

    const tempItem = {
      id: Date.now(),
      name: quickItem.name,
      price: parseFloat(quickItem.price),
      quantity: parseInt(quickItem.quantity),
      category: 'Quick Sale'
    };

    setCurrentSale([...currentSale, tempItem]);
    setQuickItem({ name: '', price: '', quantity: 1 });
    setShowQuickItem(false);
  };

  const recordCashTransaction = async () => {
    if (blockIfReadOnly('Recording cash transaction')) return;

    if (!cashTransaction.reason || !cashTransaction.amount) {
      alert('Please enter reason and amount');
      return;
    }

    const amount = parseFloat(cashTransaction.amount);
    if (isNaN(amount) || amount <= 0) {
      alert('Please enter a valid amount');
      return;
    }

    setIsProcessing(true);
    
    try {
      const number = generateNumber();
      
      const transaction = {
        id: `tx_${Date.now()}`,
        timestamp: new Date().toISOString(),
        customerName: '',
        items: [{
          name: `Cash ${cashTransaction.type === 'out' ? 'Out' : 'In'}: ${cashTransaction.reason}`,
          price: cashTransaction.type === 'out' ? -amount : amount,
          quantity: 1,
          subtotal: cashTransaction.type === 'out' ? -amount : amount
        }],
        total: cashTransaction.type === 'out' ? -amount : amount,
        paymentMethod: 'cash',
        receiptNumber: number,
        editHistory: [],
        cancelled: false,
        isCashTransaction: true,
        cashType: cashTransaction.type
      };

      await storage.set(`${currentShop.id}-tx:${transaction.id}`, JSON.stringify(transaction));
      await loadShopData();
      setCashTransaction({ type: 'out', reason: '', amount: '' });
      setShowCashModal(false);
      alert(`Cash ${cashTransaction.type} recorded! Receipt #${number}`);
    } catch (error) {
      console.error('Error saving cash transaction:', error);
      alert('Failed to save cash transaction');
    } finally {
      setIsProcessing(false);
    }
  };

  const updateQuantity = (id, quantity) => {
    if (quantity <= 0) {
      setCurrentSale(currentSale.filter(i => i.id !== id));
    } else {
      setCurrentSale(currentSale.map(i => 
        i.id === id ? { ...i, quantity } : i
      ));
    }
  };

  const completeSale = async () => {
    if (blockIfReadOnly('Completing sale')) return;

    if (currentSale.length === 0) {
      alert('No items in sale');
      return;
    }

    if (paymentMethod === 'credit' && !customerName.trim()) {
      alert('Customer name is required for credit sales');
      return;
    }

    setIsProcessing(true);
    
    try {
      const number = generateNumber();
      
      const transaction = {
        id: `tx_${Date.now()}`,
        timestamp: new Date().toISOString(),
        customerName: customerName.trim(),
        items: currentSale.map(i => ({
          name: i.name,
          price: i.price,
          quantity: i.quantity,
          subtotal: i.price * i.quantity
        })),
        total: currentSale.reduce((sum, i) => sum + (i.price * i.quantity), 0),
        paymentMethod,
        receiptNumber: paymentMethod === 'cash' ? number : null,
        invoiceNumber: paymentMethod === 'credit' ? number : null,
        editHistory: [],
        cancelled: false
      };

      await storage.set(`${currentShop.id}-tx:${transaction.id}`, JSON.stringify(transaction));
      await loadShopData();
      setCurrentSale([]);
      setPaymentMethod('cash');
      setCustomerName('');
      alert(`${paymentMethod === 'cash' ? 'Receipt' : 'Invoice'} #${number} created!`);
    } catch (error) {
      console.error('Error saving transaction:', error);
      alert('Failed to save transaction');
    } finally {
      setIsProcessing(false);
    }
  };

  const saveEditedTransaction = async () => {
    if (blockIfReadOnly('Saving transaction edits')) return;

    if (!editingTransaction) return;

    setIsProcessing(true);
    
    try {
      const changes = [];
      
      // Check timestamp change
      if (viewingTransaction.timestamp !== editingTransaction.timestamp) {
        changes.push({
          field: 'Time',
          from: new Date(viewingTransaction.timestamp).toLocaleString(),
          to: new Date(editingTransaction.timestamp).toLocaleString()
        });
      }
      
      // Check customer name change
      if (viewingTransaction.customerName !== editingTransaction.customerName) {
        changes.push({
          field: 'Customer Name',
          from: viewingTransaction.customerName || '(none)',
          to: editingTransaction.customerName || '(none)'
        });
      }
      
      // Check items changes
      if (JSON.stringify(viewingTransaction.items) !== JSON.stringify(editingTransaction.items)) {
        viewingTransaction.items.forEach((oldItem, idx) => {
          const newItem = editingTransaction.items[idx];
          if (newItem) {
            if (oldItem.name !== newItem.name) {
              changes.push({ field: `Item ${idx + 1} Name`, from: oldItem.name, to: newItem.name });
            }
            if (oldItem.price !== newItem.price) {
              changes.push({ field: `Item ${idx + 1} Price`, from: `$${oldItem.price}`, to: `$${newItem.price}` });
            }
            if (oldItem.quantity !== newItem.quantity) {
              changes.push({ field: `Item ${idx + 1} Quantity`, from: oldItem.quantity, to: newItem.quantity });
            }
          }
        });
        
        if (editingTransaction.items.length !== viewingTransaction.items.length) {
          changes.push({ 
            field: 'Items Count', 
            from: viewingTransaction.items.length, 
            to: editingTransaction.items.length 
          });
        }
      }

      const editRecord = {
        timestamp: new Date().toISOString(),
        changes: changes,
        oldTotal: viewingTransaction.total,
        newTotal: editingTransaction.items.reduce((sum, i) => sum + i.subtotal, 0)
      };

      editingTransaction.editHistory.push(editRecord);
      editingTransaction.total = editingTransaction.items.reduce((sum, i) => sum + i.subtotal, 0);

      await storage.set(`${currentShop.id}-tx:${editingTransaction.id}`, JSON.stringify(editingTransaction));
      await loadShopData();
      setEditingTransaction(null);
      setViewingTransaction(null);
      alert('Transaction updated!');
    } catch (error) {
      console.error('Error updating transaction:', error);
      alert('Failed to update transaction');
    } finally {
      setIsProcessing(false);
    }
  };

  // Theme variables
  const bgClass = darkMode ? 'bg-gray-900' : 'bg-gradient-to-br from-blue-50 to-indigo-100';
  const cardBg = darkMode ? 'bg-gray-800' : 'bg-white';
  const textPrimary = darkMode ? 'text-white' : 'text-gray-900';
  const textSecondary = darkMode ? 'text-gray-300' : 'text-gray-600';
  const textMuted = darkMode ? 'text-gray-400' : 'text-gray-500';
  const btnBg = darkMode ? 'bg-gray-700 hover:bg-gray-600' : 'bg-white hover:shadow-md';
  const btnText = darkMode ? 'text-white' : 'text-gray-700';
  const border = darkMode ? 'border-gray-700' : 'border-gray-200';
  const hoverBg = darkMode ? 'hover:bg-gray-700' : 'hover:bg-indigo-50';
  const titleColor = darkMode ? 'text-indigo-400' : 'text-indigo-600';
  const inputBg = darkMode ? 'bg-gray-700 border-gray-600 text-white' : 'bg-white border-gray-300';

  const cancelTransaction = async () => {
    if (blockIfReadOnly('Cancelling transaction')) return;

    setIsProcessing(true);
    
    try {
      const editEntry = {
        timestamp: new Date().toISOString(),
        changes: [
          {
            field: 'Status',
            from: 'Active',
            to: 'CANCELLED'
          }
        ],
        oldTotal: viewingTransaction.total,
        newTotal: viewingTransaction.total
      };

      const cancelled = { 
        ...viewingTransaction, 
        cancelled: true,
        editHistory: [...(viewingTransaction.editHistory || []), editEntry]
      };
      
      await storage.set(`${currentShop.id}-tx:${cancelled.id}`, JSON.stringify(cancelled));
      await loadShopData();
      setViewingTransaction(cancelled);
      alert('Transaction cancelled!');
    } catch (error) {
      console.error('Error cancelling:', error);
      alert('Failed to cancel transaction');
    } finally {
      setIsProcessing(false);
    }
  };

  const undoCancelTransaction = async () => {
    if (blockIfReadOnly('Undo cancel')) return;

    setIsProcessing(true);
    
    try {
      const editEntry = {
        timestamp: new Date().toISOString(),
        changes: [
          {
            field: 'Status',
            from: 'CANCELLED',
            to: 'Active'
          }
        ],
        oldTotal: viewingTransaction.total,
        newTotal: viewingTransaction.total
      };

      const restored = { 
        ...viewingTransaction, 
        cancelled: false,
        editHistory: [...(viewingTransaction.editHistory || []), editEntry]
      };
      
      await storage.set(`${currentShop.id}-tx:${restored.id}`, JSON.stringify(restored));
      await loadShopData();
      setViewingTransaction(restored);
      alert('Transaction cancellation undone!');
    } catch (error) {
      console.error('Error undoing cancel:', error);
      alert('Failed to undo cancellation');
    } finally {
      setIsProcessing(false);
    }
  };



  const getTodayTransactions = () => {
    const today = new Date().toDateString();
    return transactions.filter(tx => new Date(tx.timestamp).toDateString() === today);
  };

  const getDateTransactions = (date) => {
    const dateStr = date.toDateString();
    return transactions.filter(tx => new Date(tx.timestamp).toDateString() === dateStr);
  };

  const getDailySummary = (txs, view = 'all') => {
    let runningBalance = 0;
    const summary = [];
    
    txs.forEach(tx => {
      tx.items.forEach((item, idx) => {
        // Calculate running balance based on view filter
        let shouldCount = false;
        
        switch(view) {
          case 'cash':
            shouldCount = !tx.cancelled && tx.paymentMethod === 'cash' && !tx.isCashTransaction;
            break;
          case 'cash-all':
            shouldCount = !tx.cancelled && tx.paymentMethod === 'cash';
            break;
          case 'credit':
            shouldCount = !tx.cancelled && tx.paymentMethod === 'credit';
            break;
          case 'sales':
            shouldCount = !tx.cancelled && !tx.isCashTransaction;
            break;
          case 'all':
          default:
            shouldCount = !tx.cancelled;
            break;
        }
        
        if (shouldCount) {
          runningBalance += item.subtotal;
        }
        
        summary.push({
          txId: tx.id,
          timestamp: tx.timestamp,
          item: item,
          itemIndex: idx,
          totalItems: tx.items.length,
          paymentMethod: tx.paymentMethod,
          cancelled: tx.cancelled,
          edited: tx.editHistory.length > 0,
          isCashTransaction: tx.isCashTransaction,
          runningBalance: shouldCount ? runningBalance : null
        });
      });
    });
    
    return summary;
  };

  const getCalendarDays = () => {
    const year = calendarMonth.getFullYear();
    const month = calendarMonth.getMonth();
    const firstDay = new Date(year, month, 1);
    const lastDay = new Date(year, month + 1, 0);
    const startingDayOfWeek = firstDay.getDay();
    const days = [];
    
    for (let i = 0; i < startingDayOfWeek; i++) {
      days.push(null);
    }
    
    for (let day = 1; day <= lastDay.getDate(); day++) {
      const date = new Date(year, month, day);
      const txs = getDateTransactions(date);
      
      // Calculate total sales (sum of cash and credit sales, excluding cancelled and cash transactions)
      const totalSales = txs
        .filter(tx => !tx.cancelled && !tx.isCashTransaction)
        .reduce((sum, tx) => sum + tx.total, 0);
      
      days.push({
        date,
        day,
        txCount: txs.length,
        totalSales,
        isToday: date.toDateString() === new Date().toDateString()
      });
    }
    
    return days;
  };

  // CALENDAR VIEW
  if (showCalendar) {
    const calendarDays = getCalendarDays();
    const monthNames = ['January', 'February', 'March', 'April', 'May', 'June', 
                        'July', 'August', 'September', 'October', 'November', 'December'];
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Calendar</h1>
            <button
              onClick={() => setShowCalendar(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to POS
            </button>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="mb-4">
              {/* Desktop */}
              <div className="hidden sm:flex justify-between items-center">
                <button
                  onClick={() => setCalendarMonth(new Date(calendarMonth.getFullYear(), calendarMonth.getMonth() - 1))}
                  className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 hover:bg-gray-600 text-white' : 'bg-gray-200 hover:bg-gray-300'}`}
                >
                  ← Previous
                </button>
                <h3 className={`text-xl font-bold ${textPrimary}`}>
                  {monthNames[calendarMonth.getMonth()]} {calendarMonth.getFullYear()}
                </h3>
                <button
                  onClick={() => setCalendarMonth(new Date(calendarMonth.getFullYear(), calendarMonth.getMonth() + 1))}
                  className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 hover:bg-gray-600 text-white' : 'bg-gray-200 hover:bg-gray-300'}`}
                >
                  Next →
                </button>
              </div>

              {/* Mobile */}
              <div className="sm:hidden">
                <h3 className={`text-xl font-bold ${textPrimary} text-center mb-3`}>
                  {monthNames[calendarMonth.getMonth()]} {calendarMonth.getFullYear()}
                </h3>
                <div className="grid grid-cols-2 gap-3">
                  <button
                    onClick={() => setCalendarMonth(new Date(calendarMonth.getFullYear(), calendarMonth.getMonth() - 1))}
                    className={`w-full min-h-[44px] px-4 py-2 rounded ${darkMode ? 'bg-gray-700 hover:bg-gray-600 text-white' : 'bg-gray-200 hover:bg-gray-300'}`}
                  >
                    ← Previous
                  </button>
                  <button
                    onClick={() => setCalendarMonth(new Date(calendarMonth.getFullYear(), calendarMonth.getMonth() + 1))}
                    className={`w-full min-h-[44px] px-4 py-2 rounded ${darkMode ? 'bg-gray-700 hover:bg-gray-600 text-white' : 'bg-gray-200 hover:bg-gray-300'}`}
                  >
                    Next →
                  </button>
                </div>
              </div>
            </div>
            
            <div className="grid grid-cols-7 gap-2">
              {['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map(day => (
                <div key={day} className={`text-center font-bold py-2 ${textPrimary}`}>{day}</div>
              ))}
              
              {calendarDays.map((dayData, idx) => {
                if (!dayData) return <div key={`empty-${idx}`}></div>;
                
                return (
                  <button
                    key={idx}
                    onClick={() => {
                      if (dayData.totalSales > 0) {
                        setSelectedDate(dayData.date);
                        setShowCalendar(false);
                        setShowTransactions(true);
                      }
                    }}
                    disabled={dayData.totalSales === 0}
                    className={`aspect-square p-2 rounded ${
                      dayData.isToday ? (darkMode ? 'ring-2 ring-indigo-400' : 'ring-2 ring-indigo-500') : ''
                    } ${
                      dayData.totalSales > 0
                        ? darkMode 
                          ? 'bg-indigo-900 hover:bg-indigo-800 cursor-pointer text-white'
                          : 'bg-indigo-50 hover:bg-indigo-100 cursor-pointer'
                        : darkMode
                          ? 'bg-gray-700 cursor-not-allowed opacity-50 text-gray-500'
                          : 'bg-gray-100 cursor-not-allowed opacity-50'
                    }`}
                  >
                    <div className="font-bold">{dayData.day}</div>
                    {dayData.totalSales > 0 && (
                      <div className={`text-xs ${darkMode ? 'text-indigo-300' : 'text-indigo-600'}`}>
                        ${dayData.totalSales.toFixed(0)}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // RECEIPT MODAL
  if (showReceipt && viewingTransaction) {
    const tx = viewingTransaction;
    
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4">
        <div className={`${cardBg} rounded-lg shadow-xl p-8 max-w-md w-full`}>
          <div className="flex justify-between items-center mb-4">
            <h2 className={`text-3xl font-bold ${titleColor}`}>Receipt</h2>
            <button onClick={() => setShowReceipt(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
              <X size={24} className={textPrimary} />
            </button>
          </div>
          
          <div className={`border-b-2 border-dashed pb-4 mb-4 ${border}`}>
            <p className={`text-center text-sm ${textSecondary}`}>Thank you for your purchase!</p>
            {tx.receiptNumber && (
              <p className={`text-center font-bold text-lg mt-2 ${textPrimary}`}>Receipt #: {tx.receiptNumber}</p>
            )}
            <p className={`text-center text-xs mt-2 ${textMuted}`}>
              {new Date(tx.timestamp).toLocaleString()}
            </p>
            {tx.customerName && (
              <p className={`text-center font-semibold mt-2 ${textPrimary}`}>Customer: {tx.customerName}</p>
            )}
          </div>
          
          <div className="space-y-2 mb-6">
            {tx.items.map((item, idx) => (
              <div key={idx} className={`flex justify-between text-sm ${textPrimary}`}>
                <span>{item.name} x{item.quantity}</span>
                <span className="font-semibold">${item.subtotal.toFixed(2)}</span>
              </div>
            ))}
          </div>
          
          <div className={`border-t-2 pt-4 ${border}`}>
            <div className={`flex justify-between text-2xl font-bold ${textPrimary}`}>
              <span>Total:</span>
              <span className={titleColor}>${tx.total.toFixed(2)}</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // INVOICE MODAL
  if (showInvoice && viewingTransaction) {
    const tx = viewingTransaction;
    
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4">
        <div className={`${cardBg} rounded-lg shadow-xl p-8 max-w-md w-full`}>
          <div className="flex justify-between items-center mb-4">
            <h2 className={`text-3xl font-bold ${darkMode ? 'text-orange-400' : 'text-orange-600'}`}>Invoice</h2>
            <button onClick={() => setShowInvoice(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
              <X size={24} className={textPrimary} />
            </button>
          </div>
          
          <div className={`border-b-2 border-dashed pb-4 mb-4 ${border}`}>
            <p className={`text-center text-sm ${textSecondary}`}>Payment Due</p>
            {tx.invoiceNumber && (
              <p className={`text-center font-bold text-lg mt-2 ${textPrimary}`}>Invoice #: {tx.invoiceNumber}</p>
            )}
            <p className={`text-center text-xs mt-2 ${textMuted}`}>
              {new Date(tx.timestamp).toLocaleString()}
            </p>
            {tx.customerName && (
              <p className={`text-center font-semibold mt-2 text-lg ${textPrimary}`}>Customer: {tx.customerName}</p>
            )}
          </div>
          
          <div className="space-y-2 mb-6">
            {tx.items.map((item, idx) => (
              <div key={idx} className={`flex justify-between text-sm ${textPrimary}`}>
                <span>{item.name} x{item.quantity}</span>
                <span className="font-semibold">${item.subtotal.toFixed(2)}</span>
              </div>
            ))}
          </div>
          
          <div className={`border-t-2 pt-4 ${border}`}>
            <div className={`flex justify-between text-2xl font-bold ${textPrimary}`}>
              <span>Amount Due:</span>
              <span className={darkMode ? 'text-orange-400' : 'text-orange-600'}>${tx.total.toFixed(2)}</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // TRANSACTION DETAILS VIEW
  if (viewingTransaction && !editingTransaction) {
    const tx = viewingTransaction;
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-4xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Transaction Details</h1>
            <button
              onClick={() => setViewingTransaction(null)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back
            </button>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            <div className="mb-4">
              <p className={`text-sm ${textSecondary}`}>
                {new Date(tx.timestamp).toLocaleString()}
              </p>
              {tx.customerName && (
                <p className={`font-semibold mt-1 ${textPrimary}`}>Customer: {tx.customerName}</p>
              )}
              <div className="flex gap-2 mt-2">
                <span className={`px-2 py-1 rounded text-xs font-semibold ${
                  tx.paymentMethod === 'cash' ? 'bg-green-100 text-green-800' : 'bg-orange-100 text-orange-800'
                }`}>
                  {tx.paymentMethod.toUpperCase()}
                </span>
                {tx.cancelled && (
                  <span className="px-2 py-1 rounded text-xs font-semibold bg-red-100 text-red-800">
                    CANCELLED
                  </span>
                )}
                {tx.editHistory.length > 0 && (
                  <span className="px-2 py-1 rounded text-xs font-semibold bg-yellow-100 text-yellow-800">
                    ✏️ EDITED ({tx.editHistory.length})
                  </span>
                )}
              </div>
            </div>
            
            <div className="mb-4">
              <h3 className={`font-semibold mb-2 ${textPrimary}`}>Items:</h3>
              {tx.items.map((item, idx) => (
                <div key={idx} className={`flex justify-between py-2 border-b ${border} ${textPrimary} ${tx.cancelled ? 'line-through opacity-60' : ''}`}>
                  <span>{item.name} x{item.quantity} @ ${item.price.toFixed(2)}</span>
                  <span className="font-semibold">${item.subtotal.toFixed(2)}</span>
                </div>
              ))}
              <div className={`flex justify-between py-2 font-bold text-lg ${textPrimary}`}>
                <span>Total:</span>
                <span className={titleColor}>${tx.total.toFixed(2)}</span>
              </div>
            </div>
            
            {tx.editHistory.length > 0 && (
              <div className={`mb-4 p-3 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-50'}`}>
                <h3 className={`font-semibold mb-2 ${textPrimary}`}>Edit History:</h3>
                {tx.editHistory.map((edit, idx) => (
                  <div key={idx} className={`text-sm mb-3 pb-3 border-b last:border-b-0 ${border}`}>
                    <div className={`font-medium ${titleColor}`}>
                      Edit #{idx + 1} - {new Date(edit.timestamp).toLocaleString()}
                    </div>
                    <div className="ml-4 mt-1 space-y-1">
                      {edit.changes && edit.changes.map((change, cIdx) => (
                        <div key={cIdx} className={textSecondary}>
                          <span className="font-medium">{change.field}:</span>{' '}
                          <span className="line-through text-red-600">{change.from}</span>
                          {' → '}
                          <span className="text-green-600">{change.to}</span>
                        </div>
                      ))}
                      {edit.oldTotal !== edit.newTotal && (
                        <div className={`font-medium ${textSecondary}`}>
                          Total: ${edit.oldTotal.toFixed(2)} → ${edit.newTotal.toFixed(2)}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
            
            <div className="grid grid-cols-2 gap-2 mb-2">
              {tx.paymentMethod === 'cash' && (
                <button
                  onClick={() => setShowReceipt(true)}
                  className="bg-green-600 text-white py-2 rounded hover:bg-green-700"
                >
                  📄 View Receipt
                </button>
              )}
              {tx.paymentMethod === 'credit' && (
                <button
                  onClick={() => setShowInvoice(true)}
                  className="bg-orange-600 text-white py-2 rounded hover:bg-orange-700"
                >
                  📋 View Invoice
                </button>
              )}
              <button
                onClick={() => setEditingTransaction(JSON.parse(JSON.stringify(tx)))}
                className="bg-indigo-600 text-white py-2 rounded hover:bg-indigo-700 flex items-center justify-center gap-2"
              >
                <Edit2 size={18} /> Edit
              </button>
              {tx.cancelled && (
                <button
                  onClick={undoCancelTransaction}
                  disabled={isProcessing}
                  className={`col-span-2 py-2 rounded flex items-center justify-center gap-2 ${
                    isProcessing
                      ? 'bg-gray-400 text-white cursor-not-allowed'
                      : 'bg-blue-600 text-white hover:bg-blue-700'
                  }`}
                >
                  {isProcessing ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                      Restoring...
                    </>
                  ) : (
                    '↺ Undo Cancel'
                  )}
                </button>
              )}
            </div>
            
            {!tx.cancelled && (
              <button
                onClick={cancelTransaction}
                disabled={isProcessing}
                className={`w-full py-2 rounded flex items-center justify-center gap-2 ${
                  isProcessing
                    ? 'bg-gray-400 text-white cursor-not-allowed'
                    : 'bg-red-600 text-white hover:bg-red-700'
                }`}
              >
                {isProcessing ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                    Cancelling...
                  </>
                ) : (
                  'Cancel Transaction'
                )}
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  // EDIT TRANSACTION VIEW
  if (editingTransaction) {
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-4xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Edit Transaction</h1>
            <button
              onClick={() => setEditingTransaction(null)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back
            </button>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="mb-4">
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Time</label>
              <input
                type="datetime-local"
                value={new Date(editingTransaction.timestamp).toISOString().slice(0, 16)}
                onChange={(e) => setEditingTransaction({
                  ...editingTransaction,
                  timestamp: new Date(e.target.value).toISOString()
                })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div className="mb-4">
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>CUS</label>
              <input
                type="text"
                value={editingTransaction.customerName || ''}
                onChange={(e) => setEditingTransaction({
                  ...editingTransaction,
                  customerName: e.target.value
                })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
                placeholder="Customer name (optional)"
              />
            </div>
            
            <h3 className={`font-semibold mb-2 ${textPrimary}`}>Items:</h3>
            {editingTransaction.items.map((item, idx) => (
              <div key={idx} className="grid grid-cols-12 gap-2 mb-2">
                <input
                  type="text"
                  value={item.name}
                  onChange={(e) => {
                    const newItems = [...editingTransaction.items];
                    newItems[idx].name = e.target.value;
                    setEditingTransaction({ ...editingTransaction, items: newItems });
                  }}
                  className={`col-span-5 px-2 py-1 border rounded ${inputBg}`}
                  placeholder="Item name"
                />
                <input
                  type="number"
                  step="0.01"
                  value={item.price}
                  onChange={(e) => {
                    const newItems = [...editingTransaction.items];
                    newItems[idx].price = parseFloat(e.target.value) || 0;
                    newItems[idx].subtotal = newItems[idx].price * newItems[idx].quantity;
                    setEditingTransaction({ ...editingTransaction, items: newItems });
                  }}
                  className={`col-span-2 px-2 py-1 border rounded ${inputBg}`}
                  placeholder="Price"
                />
                <input
                  type="number"
                  value={item.quantity}
                  onChange={(e) => {
                    const newItems = [...editingTransaction.items];
                    newItems[idx].quantity = parseInt(e.target.value) || 0;
                    newItems[idx].subtotal = newItems[idx].price * newItems[idx].quantity;
                    setEditingTransaction({ ...editingTransaction, items: newItems });
                  }}
                  className={`col-span-2 px-2 py-1 border rounded ${inputBg}`}
                  placeholder="Qty"
                />
                <div className={`col-span-2 px-2 py-1 text-sm font-semibold ${textPrimary}`}>
                  ${item.subtotal.toFixed(2)}
                </div>
                <button
                  onClick={() => {
                    const newItems = editingTransaction.items.filter((_, i) => i !== idx);
                    setEditingTransaction({ ...editingTransaction, items: newItems });
                  }}
                  className="col-span-1 text-red-500 hover:text-red-700"
                >
                  <Trash2 size={18} />
                </button>
              </div>
            ))}
            
            <button
              onClick={() => {
                const newItems = [...editingTransaction.items, {
                  name: '',
                  price: 0,
                  quantity: 1,
                  subtotal: 0
                }];
                setEditingTransaction({ ...editingTransaction, items: newItems });
              }}
              className={`w-full py-2 rounded mb-4 flex items-center justify-center gap-2 ${
                darkMode 
                  ? 'bg-indigo-700 hover:bg-indigo-600 text-white' 
                  : 'bg-indigo-100 hover:bg-indigo-200 text-indigo-700'
              }`}
            >
              + Add Item
            </button>
            
            <div className={`mt-4 pt-4 border-t ${border}`}>
              <div className={`flex justify-between text-lg font-bold mb-4 ${textPrimary}`}>
                <span>Total:</span>
                <span className={titleColor}>
                  ${editingTransaction.items.reduce((sum, i) => sum + i.subtotal, 0).toFixed(2)}
                </span>
              </div>
              
              <div className="flex flex-col sm:flex-row gap-2">
                <button
                  onClick={saveEditedTransaction}
                  disabled={isProcessing}
                  className={`flex-1 py-2 rounded flex items-center justify-center gap-2 ${
                    isProcessing
                      ? 'bg-gray-400 text-white cursor-not-allowed'
                      : 'bg-green-600 text-white hover:bg-green-700'
                  }`}
                >
                  {isProcessing ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                      Saving...
                    </>
                  ) : (
                    <>
                      <Save size={18} /> Save Changes
                    </>
                  )}
                </button>
                <button
                  onClick={() => setEditingTransaction(null)}
                  disabled={isProcessing}
                  className={`flex-1 py-2 rounded ${
                    isProcessing
                      ? 'bg-gray-200 text-gray-400 cursor-not-allowed'
                      : darkMode
                        ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                        : 'bg-gray-300 text-gray-800 hover:bg-gray-400'
                  }`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // QUICK ITEM MODAL
  if (showQuickItem) {
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4 z-50">
        <div className={`${cardBg} rounded-lg shadow-xl p-6 max-w-md w-full`}>
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h2 className={`text-2xl font-bold ${titleColor}`}>Quick Sale Item</h2>
            <button onClick={() => setShowQuickItem(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
              <X size={24} className={textPrimary} />
            </button>
          </div>
          
          <div className="space-y-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Item Name</label>
              <input
                type="text"
                placeholder="Enter item name"
                value={quickItem.name}
                onChange={(e) => setQuickItem({ ...quickItem, name: e.target.value })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Unit Price</label>
              <input
                type="number"
                step="0.01"
                placeholder="0.00"
                value={quickItem.price}
                onChange={(e) => setQuickItem({ ...quickItem, price: e.target.value })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Quantity</label>
              <input
                type="number"
                min="1"
                placeholder="1"
                value={quickItem.quantity}
                onChange={(e) => setQuickItem({ ...quickItem, quantity: e.target.value })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div className="flex gap-2">
              <button
                onClick={addQuickItemToSale}
                className="flex-1 bg-indigo-600 text-white py-2 rounded hover:bg-indigo-700"
              >
                Add to Sale
              </button>
              <button
                onClick={() => {
                  setShowQuickItem(false);
                  setQuickItem({ name: '', price: '', quantity: 1 });
                }}
                className={`flex-1 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // CASH IN/OUT MODAL
  if (showCashModal) {
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4 z-50">
        <div className={`${cardBg} rounded-lg shadow-xl p-6 max-w-md w-full`}>
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h2 className={`text-2xl font-bold ${darkMode ? 'text-green-400' : 'text-green-600'}`}>Cash Transaction</h2>
            <button onClick={() => setShowCashModal(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
              <X size={24} className={textPrimary} />
            </button>
          </div>
          
          <div className="space-y-4">
            <div>
              <label className={`block text-sm font-medium mb-2 ${textPrimary}`}>Transaction Type</label>
              <div className="flex gap-2">
                <button
                  onClick={() => setCashTransaction({ ...cashTransaction, type: 'out' })}
                  className={`flex-1 py-3 rounded font-semibold ${
                    cashTransaction.type === 'out' 
                      ? 'bg-red-600 text-white' 
                      : darkMode
                        ? 'bg-gray-700 text-gray-300'
                        : 'bg-gray-200 text-gray-800'
                  }`}
                >
                  Cash Out
                </button>
                <button
                  onClick={() => setCashTransaction({ ...cashTransaction, type: 'in' })}
                  className={`flex-1 py-3 rounded font-semibold ${
                    cashTransaction.type === 'in' 
                      ? 'bg-green-600 text-white' 
                      : darkMode
                        ? 'bg-gray-700 text-gray-300'
                        : 'bg-gray-200 text-gray-800'
                  }`}
                >
                  Cash In
                </button>
              </div>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Reason</label>
              <input
                type="text"
                placeholder="e.g., Supplies, Owner withdrawal, Loan payment"
                value={cashTransaction.reason}
                onChange={(e) => setCashTransaction({ ...cashTransaction, reason: e.target.value })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Amount</label>
              <input
                type="number"
                step="0.01"
                placeholder="0.00"
                value={cashTransaction.amount}
                onChange={(e) => setCashTransaction({ ...cashTransaction, amount: e.target.value })}
                className={`w-full px-3 py-2 border rounded ${inputBg}`}
              />
            </div>
            
            <div className="flex gap-2">
              <button
                onClick={recordCashTransaction}
                disabled={isProcessing}
                className={`flex-1 text-white py-3 rounded font-semibold flex items-center justify-center gap-2 ${
                  isProcessing
                    ? 'bg-gray-400 cursor-not-allowed'
                    : cashTransaction.type === 'out'
                      ? 'bg-red-600 hover:bg-red-700'
                      : 'bg-green-600 hover:bg-green-700'
                }`}
              >
                {isProcessing ? (
                  <>
                    <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                    Processing...
                  </>
                ) : (
                  `Record Cash ${cashTransaction.type === 'out' ? 'Out' : 'In'}`
                )}
              </button>
              <button
                onClick={() => {
                  setShowCashModal(false);
                  setCashTransaction({ type: 'out', reason: '', amount: '' });
                }}
                className={`flex-1 py-3 rounded font-semibold ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // ========== AUTHENTICATION SCREENS ==========
  
  // LOGIN SCREEN
  if (!isLoggedIn && showLogin) {
    return (
      <div className={`min-h-screen ${bgClass} flex items-center justify-center p-3 sm:p-4`}>
        <div className={`max-w-md w-full ${cardBg} rounded-lg shadow-xl p-8`}>
          <h1 className={`text-2xl sm:text-4xl font-bold text-center mb-2 ${titleColor}`}>My Selen</h1>
          <p className={`text-center ${textSecondary} mb-8`}>Business Management System</p>
          
          <div className="space-y-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Account Name</label>
              <input
                type="text"
                value={loginAccountName}
                onChange={(e) => setLoginAccountName(sanitizeAccountName(e.target.value))}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="e.g., mystore1"
                maxLength={15}
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Email</label>
              <input
                type="email"
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="your.email@example.com"
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>PIN</label>
              <input
                type="password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(sanitizePin(e.target.value))}
                inputMode="numeric"
                pattern="\\d{4}"
                maxLength={4}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="Enter 4-digit PIN"
                onKeyPress={(e) => e.key === 'Enter' && handleLogin()}
              />
            </div>

            {authMessage && (
              <div className="p-3 rounded border border-red-200 bg-red-50 text-red-800 text-sm">
                {authMessage}
              </div>
            )}
            
            <button
              onClick={handleLogin}
              className="w-full px-4 py-3 bg-indigo-600 text-white rounded-lg hover:bg-indigo-700 font-semibold text-lg"
            >
              Login
            </button>
            
            <button
              onClick={() => {
                setShowLogin(false);
                setShowRegister(true);
              }}
              className={`w-full px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Create New Account
            </button>
            
            <div className={`pt-4 border-t ${border}`}>
              <label className={`block text-sm font-medium mb-2 ${textPrimary}`}>
                📤 Restore from Backup
              </label>
              <input
                type="file"
                accept=".json"
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    importAccountData(e.target.files[0]);
                  }
                }}
                className={`w-full text-sm ${textPrimary}`}
              />
              <p className={`text-xs ${textMuted} mt-1`}>Upload a previously exported backup file</p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // REGISTRATION SCREEN
  if (!isLoggedIn && showRegister) {
    return (
      <div className={`min-h-screen ${bgClass} flex items-center justify-center p-3 sm:p-4`}>
        <div className={`max-w-md w-full ${cardBg} rounded-lg shadow-xl p-8`}>
          <h1 className={`text-3xl font-bold text-center mb-2 ${titleColor}`}>Create Account</h1>
          <p className={`text-center ${textSecondary} mb-6`}>Set up your business account</p>
          
          <div className="space-y-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                Account Name <span className="text-red-500">*</span>
              </label>
              <input
                type="text"
                value={registerAccountName}
                onChange={(e) => setRegisterAccountName(sanitizeAccountName(e.target.value))}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="e.g., mystore1"
                maxLength={15}
              />
              <p className={`text-xs ${textMuted} mt-1`}>Only lowercase letters (a-z) and numbers (0-9). Max 15 characters.</p>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                Your Name <span className="text-red-500">*</span>
              </label>
              <input
                type="text"
                value={registerOwnerName}
                onChange={(e) => setRegisterOwnerName(e.target.value)}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="John Doe"
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                Your Email <span className="text-red-500">*</span>
              </label>
              <input
                type="email"
                value={registerOwnerEmail}
                onChange={(e) => setRegisterOwnerEmail(e.target.value)}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="owner@example.com"
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                PIN <span className="text-red-500">*</span>
              </label>
              <input
                type="password"
                value={registerOwnerPassword}
                onChange={(e) => setRegisterOwnerPassword(sanitizePin(e.target.value))}
                inputMode="numeric"
                pattern="\\d{4}"
                maxLength={4}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="Create a 4-digit PIN"
                onKeyPress={(e) => e.key === 'Enter' && handleRegister()}
              />
            </div>

            <div>
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                Licence Key <span className={`text-xs ${textMuted}`}>(optional)</span>
              </label>
              <input
                type="text"
                value={registerLicenseKey}
                onChange={(e) => setRegisterLicenseKey(e.target.value)}
                className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                placeholder="Leave blank for 14-day trial"
              />
              <p className={`text-xs ${textMuted} mt-1`}>If you leave this blank, a 14-day trial starts automatically.</p>
            </div>

            {authMessage && (
              <div className="p-3 rounded border border-red-200 bg-red-50 text-red-800 text-sm">
                {authMessage}
              </div>
            )}

            <button
              onClick={handleRegister}
              className="w-full px-4 py-3 bg-green-600 text-white rounded-lg hover:bg-green-700 font-semibold text-lg"
            >
              Create Account
            </button>
            
            <button
              onClick={() => {
                setShowRegister(false);
                setShowLogin(true);
              }}
              className={`w-full px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              ← Back to Login
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Logout Confirmation Modal
  if (showLogoutModal) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 ${titleColor}`}>Logout?</h2>
          <p className={`mb-4 ${textPrimary}`}>
            Are you sure you want to log out?
          </p>
          <p className={`text-sm ${textMuted} mb-4`}>
            You will need to log in again to access your account.
          </p>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => setShowLogoutModal(false)}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={confirmLogout}
              className="px-4 py-2 bg-red-600 text-white rounded hover:bg-red-700"
            >
              Logout
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Import Confirmation Modal
  if (showImportConfirmModal) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 text-orange-600`}>Import Account Data?</h2>
          <p className={`mb-4 ${textPrimary}`}>
            You are about to import data from:
          </p>
          <div className={`p-3 rounded mb-4 ${darkMode ? 'bg-gray-700' : 'bg-gray-100'}`}>
            <p className={`font-mono text-sm ${textPrimary}`}>{selectedImportFile?.name}</p>
          </div>
          <div className={`p-4 rounded mb-4 ${darkMode ? 'bg-red-900 bg-opacity-20' : 'bg-red-50'}`}>
            <p className={`text-sm font-bold ${darkMode ? 'text-red-300' : 'text-red-800'} mb-2`}>
              ⚠️ WARNING:
            </p>
            <ul className={`text-sm ${darkMode ? 'text-red-300' : 'text-red-800'} list-disc list-inside space-y-1`}>
              <li>This will overwrite your current account data</li>
              <li>All existing data will be replaced</li>
              <li>This action cannot be undone</li>
            </ul>
          </div>
          <p className={`mb-4 ${textPrimary}`}>
            Are you sure you want to continue?
          </p>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => {
                setShowImportConfirmModal(false);
                setSelectedImportFile(null);
              }}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={confirmImport}
              className="px-4 py-2 bg-orange-600 text-white rounded hover:bg-orange-700"
            >
              Yes, Import Data
            </button>
          </div>
        </div>
      </div>
    );
  }

  // No File Selected Modal
  if (showNoFileModal) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 text-yellow-600`}>No File Selected</h2>
          <p className={`mb-4 ${textPrimary}`}>
            Please select a backup file before clicking "Import Account Data".
          </p>
          <p className={`text-sm ${textMuted} mb-4`}>
            Click "Choose File" and select your .json backup file, then click "Import Account Data".
          </p>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => setShowNoFileModal(false)}
              className="w-full sm:w-auto px-4 py-2 bg-indigo-600 text-white rounded hover:bg-indigo-700"
            >
              OK
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Import Confirmation Modal
  if (showImportConfirmModal && selectedImportFile) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 text-orange-600`}>Import Account Data?</h2>
          <p className={`mb-4 ${textPrimary}`}>
            You are about to import data from:
          </p>
          <p className={`mb-4 font-mono text-sm ${darkMode ? 'bg-gray-700' : 'bg-gray-100'} p-2 rounded`}>
            {selectedImportFile.name}
          </p>
          <div className={`p-4 rounded mb-4 ${darkMode ? 'bg-red-900 bg-opacity-20' : 'bg-red-50'}`}>
            <p className={`text-sm font-bold ${darkMode ? 'text-red-300' : 'text-red-800'} mb-2`}>
              ⚠️ Warning:
            </p>
            <ul className={`text-sm ${darkMode ? 'text-red-300' : 'text-red-800'} list-disc list-inside`}>
              <li>This will overwrite your current account data</li>
              <li>All existing data will be replaced</li>
              <li>This action cannot be undone</li>
            </ul>
          </div>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => {
                setShowImportConfirmModal(false);
                setSelectedImportFile(null);
              }}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={confirmImport}
              className="px-4 py-2 bg-orange-600 text-white rounded hover:bg-orange-700 font-semibold"
            >
              Import Account Data
            </button>
          </div>
        </div>
      </div>
    );
  }

  // SETTINGS SCREEN
  if (showSettings) {
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-2xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Settings</h1>
            <button
              onClick={() => setShowSettings(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to Menu
            </button>
          </div>
          
          <div className="space-y-6">
            {/* Account Info */}
            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Account Information</h2>
              <div className="space-y-2">
                <div>
                  <p className={`text-sm ${textSecondary}`}>Account Name</p>
                  <p className={`text-lg font-semibold ${textPrimary}`}>{currentAccount?.accountName}</p>
                </div>
                <div>
                  <p className={`text-sm ${textSecondary}`}>Logged in as</p>
                  <p className={`text-lg ${textPrimary}`}>{currentUser?.name}</p>
                </div>
                <div>
                  <p className={`text-sm ${textSecondary}`}>Role</p>
                  <p className={`text-lg ${textPrimary}`}>
                    {currentUser?.role === 'owner' ? 'Owner (Full Access)' : 'User (Limited Access)'}
                  </p>
                </div>
              </div>
            </div>



            {/* Licence */}
            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Licence</h2>

              <div className="space-y-2 mb-4">
                <div className={`text-sm ${textSecondary}`}>
                  Status:{' '}
                  {licenseInfo?.ok ? (
                    licenseInfo.expired ? (
                      <span className="font-semibold text-red-600">Expired (Read-only)</span>
                    ) : (
                      <span className="font-semibold text-green-600">Active</span>
                    )
                  ) : (
                    <span className="font-semibold text-gray-500">Inactive</span>
                  )}
                </div>

                {licenseInfo?.ok && licenseInfo.payload?.plan && (
                  <div className={`text-sm ${textSecondary}`}>
                    Plan: <span className={`font-semibold ${textPrimary}`}>{String(licenseInfo.payload.plan).toUpperCase()}</span>
                  </div>
                )}

                {licenseInfo?.ok && licenseInfo.payload?.expires_at && (
                  <div className={`text-sm ${textSecondary}`}>
                    Expires:{' '}
                    <span className={`font-semibold ${textPrimary}`}>{new Date(licenseInfo.payload.expires_at * 1000).toLocaleString()}</span>
                  </div>
                )}

                {!canEdit && (
                  <div className={`p-3 rounded ${darkMode ? 'bg-yellow-900 bg-opacity-20' : 'bg-yellow-50'}`}>
                    <div className={`text-sm font-semibold ${darkMode ? 'text-yellow-300' : 'text-yellow-800'}`}>Read-only mode</div>
                    <div className={`text-xs ${darkMode ? 'text-yellow-300' : 'text-yellow-800'}`}>
                      Your trial or licence has expired. You can still view your records, but edits are disabled.
                    </div>
                  </div>
                )}
              </div>

              {!isOwner ? (
                <p className={`text-sm ${textMuted}`}>Only the account owner can renew the licence.</p>
              ) : (
                <div>
                  <label className={`block text-sm font-medium mb-2 ${textPrimary}`}>Enter new licence key</label>
                  <input
                    type="text"
                    value={renewLicenseKey}
                    onChange={(e) => setRenewLicenseKey(e.target.value)}
                    className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary} mb-3`}
                    placeholder="Paste key here"
                  />
                  <button
                    onClick={async () => {
                      const kRaw = (renewLicenseKey || '').trim();
                      const k = SHORT_KEY_RE.test(kRaw) ? formatShortKey(kRaw) : kRaw;
                      if (!k) {
                        alert('Please paste a licence key');
                        return;
                      }
                      const check = await verifyLicenseKey(k, currentAccount?.accountName || '');
                      if (!check.ok) {
                        alert('Invalid licence key: ' + (check.reason || 'Unknown error'));
                        return;
                      }
                      if (check.expired) {
                        alert('This licence key has expired. Please request a new key.');
                        return;
                      }
                      await storage.set(`${currentAccount.id}-license`, k);
                      setRenewLicenseKey('');
                      await refreshLicenseForAccount(currentAccount.id, currentAccount.accountName);
                      alert('Licence activated!');
                    }}
                    className="w-full px-4 py-3 bg-indigo-600 text-white rounded-lg hover:bg-indigo-700 font-semibold"
                  >
                    Activate Key
                  </button>
                </div>
              )}
            </div>

            {/* Theme Toggle */}
            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Appearance</h2>
              <div className="flex justify-between items-center">
                <div>
                  <h3 className={`font-semibold ${textPrimary}`}>Theme</h3>
                  <p className={`text-sm ${textSecondary}`}>
                    {darkMode ? 'Dark Mode' : 'Light Mode'}
                  </p>
                </div>
                <button
                  onClick={() => setDarkMode(!darkMode)}
                  className={`relative inline-flex h-12 w-24 items-center rounded-full transition-colors ${
                    darkMode ? 'bg-indigo-600' : 'bg-gray-300'
                  }`}
                >
                  <span
                    className={`inline-block h-10 w-10 transform rounded-full bg-white shadow-lg transition-transform flex items-center justify-center ${
                      darkMode ? 'translate-x-12' : 'translate-x-1'
                    }`}
                  >
                    {darkMode ? <Moon size={20} className="text-indigo-600" /> : <Sun size={20} className="text-yellow-500" />}
                  </span>
                </button>
              </div>
            </div>

            {/* Backup & Restore */}
            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Backup & Restore</h2>
              
              {/* Export Data */}
              <div className="mb-6">
                <button
                  onClick={exportAccountData}
                  className="w-full px-4 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 font-semibold"
                >
                  📥 Export Account Data
                </button>
                <p className={`text-xs ${textMuted} mt-1`}>
                  Download a backup of all your account data
                </p>
              </div>

              {/* Import Data */}
              <div>
                <label className={`block text-sm font-medium mb-2 ${textPrimary}`}>
                  📤 Select Backup File
                </label>
                <input
                  type="file"
                  accept=".json"
                  onChange={(e) => {
                    if (e.target.files && e.target.files[0]) {
                      setSelectedImportFile(e.target.files[0]);
                      console.log('File selected:', e.target.files[0].name);
                    }
                  }}
                  className={`w-full px-3 py-2 border rounded ${inputBg} ${textPrimary} mb-3`}
                />
                
                {selectedImportFile && (
                  <div className={`p-3 rounded mb-3 ${darkMode ? 'bg-green-900 bg-opacity-20' : 'bg-green-50'}`}>
                    <p className={`text-sm ${darkMode ? 'text-green-300' : 'text-green-800'}`}>
                      ✓ Selected: <span className="font-mono">{selectedImportFile.name}</span>
                    </p>
                  </div>
                )}
                
                <button
                  onClick={handleImportClick}
                  className={`w-full px-4 py-3 rounded-lg font-semibold ${
                    selectedImportFile
                      ? 'bg-orange-600 text-white hover:bg-orange-700'
                      : 'bg-gray-400 text-gray-200 cursor-not-allowed'
                  }`}
                  disabled={!selectedImportFile}
                >
                  Import Account Data
                </button>
                
                <p className={`text-xs ${textMuted} mt-1`}>
                  Select a backup file above, then click Import
                </p>
              </div>
            </div>

            {/* Logout */}
            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Session</h2>
              <button
                onClick={handleLogout}
                className="w-full px-4 py-3 bg-red-600 text-white rounded-lg hover:bg-red-700 font-semibold"
              >
                🚪 Logout
              </button>
              <p className={`text-xs ${textMuted} mt-1`}>
                Log out of your account
              </p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // CSV MODAL
  if (showCSVModal) {
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4 z-50">
        <div className={`${cardBg} rounded-lg shadow-xl p-6 max-w-4xl w-full max-h-[80vh] flex flex-col`}>
          <div className="flex justify-between items-center mb-4">
            <div>
              <h2 className={`text-2xl font-bold ${titleColor}`}>CSV Export</h2>
              <p className={`text-sm ${textSecondary}`}>{csvFilename}</p>
            </div>
            <button onClick={() => setShowCSVModal(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
              <X size={24} className={textPrimary} />
            </button>
          </div>
          
          <div className={`flex-1 overflow-y-auto mb-4 p-4 rounded border ${darkMode ? 'bg-gray-900 border-gray-700' : 'bg-gray-50 border-gray-300'}`}>
            <pre className={`text-xs ${textPrimary} whitespace-pre font-mono`}>{csvContent}</pre>
          </div>
          
          <div className="flex gap-2">
            <button
              onClick={copyCSVToClipboard}
              className="flex-1 bg-indigo-600 text-white py-3 rounded hover:bg-indigo-700 font-semibold"
            >
              📋 Copy to Clipboard
            </button>
            <button
              onClick={() => setShowCSVModal(false)}
              className={`flex-1 py-3 rounded font-semibold ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
            >
              Close
            </button>
          </div>
          
          <p className={`text-sm ${textMuted} mt-3 text-center`}>
            Copy the CSV data above and paste it into Excel, Google Sheets, or save as a .csv file
          </p>
        </div>
      </div>
    );
  }

  // DELETE CONFIRMATION MODAL
  if (deletingItemId) {
    const itemToDelete = items.find(i => i.id === deletingItemId);
    
    return (
      <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4 z-50">
        <div className={`${cardBg} rounded-lg shadow-xl p-6 max-w-md w-full`}>
          <h2 className={`text-xl font-bold mb-4 ${textPrimary}`}>Delete Item?</h2>
          <p className={`mb-6 ${textSecondary}`}>
            Are you sure you want to delete "{itemToDelete?.name}"? This action cannot be undone.
          </p>
          <div className="flex gap-2">
            <button
              onClick={() => confirmDeleteItem(deletingItemId)}
              className="flex-1 bg-red-600 text-white py-2 rounded hover:bg-red-700"
            >
              Delete
            </button>
            <button
              onClick={() => setDeletingItemId(null)}
              className={`flex-1 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
            >
              Cancel
            </button>
          </div>
        </div>
      </div>
    );
  }

  // ITEM MANAGER VIEW
  if (showItemManager) {
    const categories = ['all', ...new Set(items.map(i => i.category))];
    const predefinedColors = [
      '#6366f1', // Indigo
      '#ef4444', // Red
      '#f59e0b', // Amber
      '#10b981', // Emerald
      '#3b82f6', // Blue
      '#8b5cf6', // Purple
      '#ec4899', // Pink
      '#06b6d4', // Cyan
    ];
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Manage Items</h1>
            <button
              onClick={() => setShowItemManager(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to POS
            </button>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            {!editingItem && (
              <div className={`mb-6 p-4 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-50'}`}>
                <h3 className={`font-semibold mb-3 ${textPrimary}`}>Add New Item</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 mb-2">
                  <input
                    type="text"
                    placeholder="Item name"
                    value={newItem.name}
                    onChange={(e) => setNewItem({ ...newItem, name: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="number"
                    step="0.01"
                    placeholder="Price"
                    value={newItem.price}
                    onChange={(e) => setNewItem({ ...newItem, price: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="text"
                    placeholder="Category"
                    value={newItem.category}
                    onChange={(e) => setNewItem({ ...newItem, category: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="text"
                    placeholder="HEX (#6366f1)"
                    value={newItem.color}
                    onChange={(e) => setNewItem({ ...newItem, color: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                    maxLength={7}
                  />
                </div>
                <div className="flex gap-2 mb-2">
                  {predefinedColors.map(color => (
                    <button
                      key={color}
                      onClick={() => setNewItem({ ...newItem, color })}
                      className={`w-10 h-10 rounded border-2 ${
                        newItem.color === color ? 'border-white ring-2 ring-indigo-500' : 'border-gray-300'
                      }`}
                      style={{ backgroundColor: color }}
                      title={color}
                    />
                  ))}
                </div>
                <button
                  onClick={addItem}
                  className="w-full bg-indigo-600 text-white py-2 rounded hover:bg-indigo-700"
                >
                  Add Item
                </button>
              </div>
            )}
            
            {editingItem && (
              <div className={`mb-6 p-4 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-50'}`}>
                <h3 className={`font-semibold mb-3 ${textPrimary}`}>Edit Item</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 mb-2">
                  <input
                    type="text"
                    placeholder="Item name"
                    value={editingItem.name}
                    onChange={(e) => setEditingItem({ ...editingItem, name: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="number"
                    step="0.01"
                    placeholder="Price"
                    value={editingItem.price}
                    onChange={(e) => setEditingItem({ ...editingItem, price: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="text"
                    placeholder="Category"
                    value={editingItem.category}
                    onChange={(e) => setEditingItem({ ...editingItem, category: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                  />
                  <input
                    type="text"
                    placeholder="HEX (#6366f1)"
                    value={editingItem.color}
                    onChange={(e) => setEditingItem({ ...editingItem, color: e.target.value })}
                    className={`px-3 py-2 border rounded ${inputBg}`}
                    maxLength={7}
                  />
                </div>
                <div className="flex gap-2 mb-2">
                  {predefinedColors.map(color => (
                    <button
                      key={color}
                      onClick={() => setEditingItem({ ...editingItem, color })}
                      className={`w-10 h-10 rounded border-2 ${
                        editingItem.color === color ? 'border-white ring-2 ring-indigo-500' : 'border-gray-300'
                      }`}
                      style={{ backgroundColor: color }}
                      title={color}
                    />
                  ))}
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={updateItem}
                    className="flex-1 bg-green-600 text-white py-2 rounded hover:bg-green-700"
                  >
                    Save Changes
                  </button>
                  <button
                    onClick={() => setEditingItem(null)}
                    className={`flex-1 py-2 rounded ${darkMode ? 'bg-gray-600 text-white hover:bg-gray-500' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
            
            <h3 className={`font-semibold mb-3 ${textPrimary}`}>Current Items ({items.length})</h3>
            <div className="space-y-2">
              {items.map(item => (
                <div 
                  key={item.id} 
                  className={`flex justify-between items-center p-3 rounded border-l-4`}
                  style={{ 
                    borderLeftColor: item.color || '#6366f1',
                    backgroundColor: darkMode ? '#374151' : '#f9fafb'
                  }}
                >
                  <div>
                    <div className={`font-medium ${textPrimary}`}>{item.name}</div>
                    <div className={textSecondary}>
                      ${item.price.toFixed(2)} • {item.category}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={() => setEditingItem({...item})}
                      className={`p-2 rounded ${darkMode ? 'hover:bg-gray-600' : 'hover:bg-gray-200'}`}
                    >
                      <Edit2 size={18} className="text-indigo-500" />
                    </button>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setDeletingItemId(item.id);
                      }}
                      className={`p-2 rounded ${darkMode ? 'hover:bg-gray-600' : 'hover:bg-gray-200'}`}
                    >
                      <Trash2 size={18} className="text-red-500" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // RECEIPTS VIEW
  if (showReceiptsView) {
    const receipts = transactions.filter(tx => tx.paymentMethod === 'cash');
    const receiptItems = [];
    
    receipts.forEach(tx => {
      tx.items.forEach(item => {
        receiptItems.push({
          tx: tx,
          item: item
        });
      });
    });
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>All Receipts</h1>
            <div className="flex gap-2">
              <button
                onClick={showReceiptsCSV}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow flex items-center gap-2`}
              >
                📥 Export CSV
              </button>
              <button
                onClick={() => setShowReceiptsView(false)}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
              >
                ← Back to POS
              </button>
            </div>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className={`border-b-2 ${border}`}>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>REC#</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>CUS</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>ITEM</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>QTY</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>PRIC</th>
                  </tr>
                </thead>
                <tbody>
                  {receiptItems.map((row, idx) => (
                    <tr 
                      key={idx}
                      onClick={() => setViewingTransaction(row.tx)}
                      className={`border-b ${border} cursor-pointer ${hoverBg}`}
                    >
                      <td className={`py-2 px-2 font-semibold ${textPrimary}`}>{row.tx.receiptNumber}</td>
                      <td className={`py-2 px-2 ${textSecondary}`}>{row.tx.customerName || '-'}</td>
                      <td className={`py-2 px-2 ${textPrimary}`}>{row.item.name}</td>
                      <td className={`py-2 px-2 text-right ${textPrimary}`}>{row.item.quantity}</td>
                      <td className={`py-2 px-2 text-right font-semibold ${textPrimary}`}>${row.item.subtotal.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {receiptItems.length === 0 && (
                <p className={`${textMuted} text-center py-8`}>No receipts yet</p>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // INVOICES VIEW
  if (showInvoicesView) {
    const invoices = transactions.filter(tx => tx.paymentMethod === 'credit').sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${darkMode ? 'text-orange-400' : 'text-orange-600'}`}>All Invoices</h1>
            <div className="flex gap-2">
              <button
                onClick={showInvoicesCSV}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow flex items-center gap-2`}
              >
                📥 Export CSV
              </button>
              <button
                onClick={() => setShowInvoicesView(false)}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
              >
                ← Back to POS
              </button>
            </div>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className={`border-b-2 ${border}`}>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>INV#</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>CUS</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>ITEM</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>QTY</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>AMNT</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>COST</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>BAL</th>
                  </tr>
                </thead>
                <tbody>
                  {(() => {
                    let runningBalance = 0;
                    const rows = [];
                    
                    invoices.forEach(invoice => {
                      invoice.items.forEach((item, itemIndex) => {
                        // Only add to running balance on the first item of each invoice
                        if (itemIndex === 0) {
                          runningBalance += invoice.total;
                        }
                        
                        rows.push(
                          <tr 
                            key={`${invoice.id}-${itemIndex}`}
                            onClick={() => setViewingTransaction(invoice)}
                            className={`border-b ${border} cursor-pointer ${hoverBg}`}
                          >
                            {itemIndex === 0 ? (
                              <>
                                <td className={`py-2 px-2 ${textPrimary} font-semibold`} rowSpan={invoice.items.length}>
                                  {invoice.invoiceNumber}
                                </td>
                                <td className={`py-2 px-2 ${textSecondary}`} rowSpan={invoice.items.length}>
                                  {invoice.customerName || '-'}
                                </td>
                              </>
                            ) : null}
                            <td className={`py-2 px-2 ${textPrimary}`}>{item.name}</td>
                            <td className={`py-2 px-2 text-right ${textPrimary}`}>{item.quantity}</td>
                            <td className={`py-2 px-2 text-right ${textPrimary}`}>${item.price.toFixed(2)}</td>
                            <td className={`py-2 px-2 text-right ${textPrimary}`}>${item.subtotal.toFixed(2)}</td>
                            {itemIndex === 0 ? (
                              <td className={`py-2 px-2 text-right font-bold ${darkMode ? 'text-orange-400' : 'text-orange-600'}`} rowSpan={invoice.items.length}>
                                ${runningBalance.toFixed(2)}
                              </td>
                            ) : null}
                          </tr>
                        );
                      });
                    });
                    
                    return rows;
                  })()}
                </tbody>
              </table>
              {invoices.length === 0 && (
                <p className={`${textMuted} text-center py-8`}>No invoices yet</p>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // MAIN APP
  if (showTransactions) {
    const displayTxs = selectedDate ? getDateTransactions(selectedDate) : transactions;
    const dailySummary = getDailySummary(displayTxs, transactionView);
    
    // Separate cash sales from cash in/out transactions
    const cashSales = displayTxs.filter(tx => !tx.cancelled && tx.paymentMethod === 'cash' && !tx.isCashTransaction).reduce((sum, tx) => sum + tx.total, 0);
    const creditSales = displayTxs.filter(tx => !tx.cancelled && tx.paymentMethod === 'credit').reduce((sum, tx) => sum + tx.total, 0);
    const cashIn = displayTxs.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'in').reduce((sum, tx) => sum + tx.total, 0);
    const cashOut = displayTxs.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'out').reduce((sum, tx) => sum + Math.abs(tx.total), 0);
    const totalSales = cashSales + creditSales;
    const cashBalance = cashSales + cashIn - cashOut;

    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Transactions</h1>
            <div className="flex gap-2">
              <button
                onClick={showTransactionsCSV}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow flex items-center gap-2`}
              >
                📥 Export CSV
              </button>
              <button
                onClick={() => {
                  setShowTransactions(false);
                  setSelectedDate(null);
                }}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
              >
                ← Back to POS
              </button>
            </div>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="flex justify-between items-center mb-4">
              <h2 className={`text-2xl font-semibold ${textPrimary}`}>
                {selectedDate 
                  ? selectedDate.toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })
                  : "All Transactions"
                }
              </h2>
              {selectedDate && (
                <button
                  onClick={() => setSelectedDate(null)}
                  className={`text-sm ${titleColor} ${darkMode ? 'hover:text-indigo-300' : 'hover:text-indigo-800'}`}
                >
                  View All
                </button>
              )}
            </div>
            
            <div className={`grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4 mb-4 p-4 rounded ${darkMode ? 'bg-gray-700' : 'bg-indigo-50'}`}>
              <div>
                <div className={textSecondary}>Total Sales</div>
                <div className={`text-xl font-bold ${titleColor}`}>${totalSales.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash Balance</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-emerald-400' : 'text-emerald-600'}`}>${cashBalance.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash Sales</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-blue-400' : 'text-blue-600'}`}>${cashSales.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Credit Sales</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-orange-400' : 'text-orange-600'}`}>${creditSales.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash In</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-green-400' : 'text-green-600'}`}>${cashIn.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash Out</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-red-400' : 'text-red-600'}`}>${cashOut.toFixed(2)}</div>
              </div>
            </div>
            
            <div className="flex items-center gap-2 mb-4 flex-wrap">
              <span className={`text-sm font-medium ${textPrimary}`}>Running Balance View:</span>
              <button
                onClick={() => setTransactionView('cash')}
                className={`px-3 py-1.5 rounded text-sm font-medium ${
                  transactionView === 'cash'
                    ? 'bg-blue-600 text-white'
                    : darkMode
                      ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                      : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                Cash Sales
              </button>
              <button
                onClick={() => setTransactionView('credit')}
                className={`px-3 py-1.5 rounded text-sm font-medium ${
                  transactionView === 'credit'
                    ? 'bg-orange-600 text-white'
                    : darkMode
                      ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                      : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                Credit Sales
              </button>
              <button
                onClick={() => setTransactionView('sales')}
                className={`px-3 py-1.5 rounded text-sm font-medium ${
                  transactionView === 'sales'
                    ? 'bg-indigo-600 text-white'
                    : darkMode
                      ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                      : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                Cash/Credit Sales
              </button>
              <button
                onClick={() => setTransactionView('cash-all')}
                className={`px-3 py-1.5 rounded text-sm font-medium ${
                  transactionView === 'cash-all'
                    ? 'bg-teal-600 text-white'
                    : darkMode
                      ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                      : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                Cash Transactions
              </button>
              <button
                onClick={() => setTransactionView('all')}
                className={`px-3 py-1.5 rounded text-sm font-medium ${
                  transactionView === 'all'
                    ? 'bg-emerald-600 text-white'
                    : darkMode
                      ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                      : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                }`}
              >
                All Transactions
              </button>
            </div>
            
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className={`border-b-2 ${border}`}>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>DATE</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>TIME</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>ITEM</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>QTY</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>COST</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>BAL</th>
                  </tr>
                </thead>
                <tbody>
                  {dailySummary.map((row, idx) => {
                    const tx = displayTxs.find(t => t.id === row.txId);
                    
                    return (
                      <tr 
                        key={idx}
                        onClick={() => setViewingTransaction(tx)}
                        className={`border-b ${border} cursor-pointer ${hoverBg} ${
                          row.cancelled ? (darkMode ? 'bg-red-900 bg-opacity-20' : 'bg-red-50') : row.paymentMethod === 'credit' ? (darkMode ? 'bg-orange-900 bg-opacity-20' : 'bg-orange-50') : ''
                        }`}
                      >
                        {row.itemIndex === 0 ? (
                          <>
                            <td className={`py-2 px-2 ${textPrimary}`} rowSpan={row.totalItems}>
                              {new Date(row.timestamp).toLocaleDateString()}
                            </td>
                            <td className={`py-2 px-2 ${textPrimary}`} rowSpan={row.totalItems}>
                              {new Date(row.timestamp).toLocaleTimeString()}
                            </td>
                          </>
                        ) : null}
                        <td className={`py-2 px-2 ${textPrimary} ${row.cancelled ? 'line-through' : ''}`}>
                          {row.item.name}
                          {row.edited && <span className={darkMode ? 'text-orange-400' : 'text-orange-600'}> *</span>}
                          {row.cancelled && <span className="ml-2 text-xs px-1 py-0.5 bg-red-500 text-white rounded">CANCELLED</span>}
                          {row.paymentMethod === 'credit' && !row.cancelled && (
                            <span className="ml-2 text-xs px-1 py-0.5 bg-orange-500 text-white rounded">CREDIT</span>
                          )}
                        </td>
                        <td className={`py-2 px-2 text-right ${textPrimary} ${row.cancelled ? 'line-through' : ''}`}>
                          {row.item.quantity}
                        </td>
                        <td className={`py-2 px-2 text-right font-semibold ${textPrimary} ${row.cancelled ? 'line-through' : ''}`}>
                          ${row.item.subtotal.toFixed(2)}
                        </td>
                        <td className={`py-2 px-2 text-right font-bold ${titleColor}`}>
                          {row.runningBalance !== null ? `$${row.runningBalance.toFixed(2)}` : '-'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // RENAME SHOP MODAL
  if (showRenameModal && shopToRename) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 ${darkMode ? 'text-indigo-400' : 'text-indigo-600'}`}>
            Rename Shop
          </h2>
          <p className={`mb-4 ${textSecondary}`}>
            Current name: <span className={`font-semibold ${textPrimary}`}>{shopToRename.name}</span>
          </p>
          <input
            type="text"
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            placeholder="Enter new shop name"
            className={`w-full px-3 py-2 border rounded mb-4 ${inputBg} ${textPrimary}`}
            autoFocus
            onKeyPress={(e) => {
              if (e.key === 'Enter') {
                renameShop(shopToRename.id, renameValue);
                setShowRenameModal(false);
                setShopToRename(null);
                setRenameValue('');
              }
            }}
          />
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => {
                setShowRenameModal(false);
                setShopToRename(null);
                setRenameValue('');
              }}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={() => {
                renameShop(shopToRename.id, renameValue);
                setShowRenameModal(false);
                setShopToRename(null);
                setRenameValue('');
              }}
              className="px-4 py-2 bg-indigo-600 text-white rounded hover:bg-indigo-700"
            >
              Rename Shop
            </button>
          </div>
        </div>
      </div>
    );
  }

  // DELETE SHOP MODAL
  if (showDeleteModal && shopToDelete) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 text-red-600`}>
            Delete Shop?
          </h2>
          <p className={`mb-4 ${textPrimary}`}>
            Are you sure you want to delete <span className="font-bold">"{shopToDelete.name}"</span>?
          </p>
          <div className={`p-4 rounded mb-4 ${darkMode ? 'bg-red-900 bg-opacity-20' : 'bg-red-50'}`}>
            <p className={`text-sm ${darkMode ? 'text-red-300' : 'text-red-800'}`}>
              ⚠️ This will permanently delete:
            </p>
            <ul className={`text-sm mt-2 list-disc list-inside ${darkMode ? 'text-red-300' : 'text-red-800'}`}>
              <li>All items and inventory</li>
              <li>All transactions (cash & credit)</li>
              <li>All customer/debtor records</li>
              <li>All payment records</li>
            </ul>
            <p className={`text-sm mt-2 font-bold ${darkMode ? 'text-red-300' : 'text-red-800'}`}>
              This action cannot be undone!
            </p>
          </div>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => {
                setShowDeleteModal(false);
                setShopToDelete(null);
              }}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={() => {
                deleteShop(shopToDelete.id);
                setShowDeleteModal(false);
                setShopToDelete(null);
              }}
              className="px-4 py-2 bg-red-600 text-white rounded hover:bg-red-700"
            >
              Delete Permanently
            </button>
          </div>
        </div>
      </div>
    );
  }

  // SHOP MANAGER SCREEN
  if (showShopManager) {
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-4xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Shop Management</h1>
            <button
              onClick={() => setShowShopManager(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to Menu
            </button>
          </div>

          {/* Create New Shop */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Create New Shop</h2>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                value={newShopName}
                onChange={(e) => setNewShopName(e.target.value)}
                placeholder="Enter shop name"
                className={`w-full sm:flex-1 px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
                onKeyPress={(e) => e.key === 'Enter' && createShop()}
              />
              <button
                onClick={createShop}
                className="w-full sm:w-auto px-6 py-2 bg-green-600 text-white rounded hover:bg-green-700"
              >
                Create Shop
              </button>
            </div>
          </div>

          {/* Existing Shops */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Your Shops ({shops.length})</h2>
            <div className="space-y-3">
              {shops.map(shop => (
                <div
                  key={shop.id}
                  className={`p-4 rounded-lg border-2 ${
                    currentShop && shop.id === currentShop.id
                      ? 'border-indigo-600 ' + (darkMode ? 'bg-indigo-900 bg-opacity-20' : 'bg-indigo-50')
                      : darkMode ? 'border-gray-700 bg-gray-800' : 'border-gray-200 bg-white'
                  }`}
                >
                  <div className="flex justify-between items-center">
                    <div className="flex-1">
                      <h3 className={`text-xl font-semibold ${textPrimary}`}>
                        {shop.name}
                        {currentShop && shop.id === currentShop.id && (
                          <span className="ml-2 text-sm px-2 py-0.5 bg-indigo-600 text-white rounded">
                            Active
                          </span>
                        )}
                      </h3>
                      <p className={`text-sm ${textMuted}`}>
                        Created: {new Date(shop.createdAt).toLocaleDateString()}
                      </p>
                    </div>
                    <div className="flex gap-2">
                      {(!currentShop || shop.id !== currentShop.id) && (
                        <button
                          onClick={() => switchShop(shop.id)}
                          className="px-4 py-2 bg-indigo-600 text-white rounded hover:bg-indigo-700"
                        >
                          Switch
                        </button>
                      )}
                      <button
                        onClick={() => {
                          setShopToRename(shop);
                          setRenameValue(shop.name);
                          setShowRenameModal(true);
                        }}
                        className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
                      >
                        Rename
                      </button>
                      <button
                        onClick={() => {
                          if (shops.length === 1) {
                            alert('Cannot delete the last shop. You must have at least one shop.');
                            return;
                          }
                          setShopToDelete(shop);
                          setShowDeleteModal(true);
                        }}
                        disabled={shops.length === 1}
                        className={`w-full sm:w-auto px-4 py-2 rounded ${
                          shops.length === 1
                            ? 'bg-gray-400 text-white cursor-not-allowed'
                            : 'bg-red-600 text-white hover:bg-red-700'
                        }`}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // BANK SCREEN
  if (showBank) {
    // Calculate daily aggregates for bank transactions
    const dailyBankData = {};
    
    // Group transactions by date
    transactions.forEach(tx => {
      if (tx.cancelled) return;
      
      const date = new Date(tx.timestamp).toDateString();
      if (!dailyBankData[date]) {
        dailyBankData[date] = {
          date: new Date(tx.timestamp),
          cashSales: 0,
          cashIn: 0,
          cashOut: 0,
          debtPayments: 0
        };
      }
      
      // Add cash sales (not cash in/out transactions)
      if (tx.paymentMethod === 'cash' && !tx.isCashTransaction) {
        dailyBankData[date].cashSales += tx.total;
      }
      // Add cash in
      else if (tx.isCashTransaction && tx.cashType === 'in') {
        dailyBankData[date].cashIn += tx.total;
      }
      // Add cash out
      else if (tx.isCashTransaction && tx.cashType === 'out') {
        dailyBankData[date].cashOut += Math.abs(tx.total);
      }
    });
    
    // Add debt payments by date
    payments.forEach(payment => {
      if (payment.cancelled) return;
      
      const date = new Date(payment.timestamp).toDateString();
      if (!dailyBankData[date]) {
        dailyBankData[date] = {
          date: new Date(payment.timestamp),
          cashSales: 0,
          cashIn: 0,
          cashOut: 0,
          debtPayments: 0
        };
      }
      dailyBankData[date].debtPayments += payment.amountPaid;
    });
    
    // Convert to array and sort by date
    const dailyEntries = Object.values(dailyBankData).sort((a, b) => a.date - b.date);
    
    // Calculate running balance and create table rows
    let runningBalance = 0;
    const bankRows = [];
    
    dailyEntries.forEach(day => {
      const dateStr = day.date.toLocaleDateString();
      const timeStr = day.date.toLocaleTimeString();
      
      // Add cash sales row if any
      if (day.cashSales > 0) {
        runningBalance += day.cashSales;
        bankRows.push({
          date: dateStr,
          time: timeStr,
          detail: 'Cash Sales',
          debit: null,
          credit: day.cashSales,
          balance: runningBalance,
          timestamp: day.date
        });
      }
      
      // Add cash in row if any
      if (day.cashIn > 0) {
        runningBalance += day.cashIn;
        bankRows.push({
          date: dateStr,
          time: timeStr,
          detail: 'Cash In',
          debit: null,
          credit: day.cashIn,
          balance: runningBalance,
          timestamp: day.date
        });
      }
      
      // Add debt payments row if any
      if (day.debtPayments > 0) {
        runningBalance += day.debtPayments;
        bankRows.push({
          date: dateStr,
          time: timeStr,
          detail: 'Debt Payments Received',
          debit: null,
          credit: day.debtPayments,
          balance: runningBalance,
          timestamp: day.date
        });
      }
      
      // Add cash out row if any
      if (day.cashOut > 0) {
        runningBalance -= day.cashOut;
        bankRows.push({
          date: dateStr,
          time: timeStr,
          detail: 'Cash Out',
          debit: day.cashOut,
          credit: null,
          balance: runningBalance,
          timestamp: day.date
        });
      }
    });
    
    // Calculate totals
    const totalCashSales = transactions.filter(tx => !tx.cancelled && tx.paymentMethod === 'cash' && !tx.isCashTransaction).reduce((sum, tx) => sum + tx.total, 0);
    const totalCashIn = transactions.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'in').reduce((sum, tx) => sum + tx.total, 0);
    const totalCashOut = transactions.filter(tx => !tx.cancelled && tx.isCashTransaction && tx.cashType === 'out').reduce((sum, tx) => sum + Math.abs(tx.total), 0);
    const totalDebtPayments = payments.filter(p => !p.cancelled).reduce((sum, p) => sum + p.amountPaid, 0);
    const totalBankBalance = totalCashSales + totalCashIn - totalCashOut + totalDebtPayments;
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Bank Account</h1>
            <button
              onClick={() => setShowBank(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to Menu
            </button>
          </div>

          {/* Summary */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Account Summary</h2>
            <div className={`grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4 p-4 rounded ${darkMode ? 'bg-gray-700' : 'bg-indigo-50'}`}>
              <div>
                <div className={textSecondary}>Balance</div>
                <div className={`text-2xl font-bold ${darkMode ? 'text-emerald-400' : 'text-emerald-600'}`}>${totalBankBalance.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash Sales</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-blue-400' : 'text-blue-600'}`}>${totalCashSales.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash In</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-green-400' : 'text-green-600'}`}>${totalCashIn.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Cash Out</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-red-400' : 'text-red-600'}`}>${totalCashOut.toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Debt Payments</div>
                <div className={`text-xl font-bold ${darkMode ? 'text-purple-400' : 'text-purple-600'}`}>${totalDebtPayments.toFixed(2)}</div>
              </div>
            </div>
          </div>

          {/* Bank Transactions Table */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Bank Transactions</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className={`border-b-2 ${border}`}>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>DATE</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>TIME</th>
                    <th className={`text-left py-2 px-2 ${textPrimary}`}>DET</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>DB</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>CR</th>
                    <th className={`text-right py-2 px-2 ${textPrimary}`}>BAL</th>
                  </tr>
                </thead>
                <tbody>
                  {bankRows.map((row, idx) => (
                    <tr key={idx} className={`border-b ${border}`}>
                      <td className={`py-2 px-2 ${textPrimary}`}>{row.date}</td>
                      <td className={`py-2 px-2 ${textPrimary}`}>{row.time}</td>
                      <td className={`py-2 px-2 ${textPrimary}`}>{row.detail}</td>
                      <td className={`py-2 px-2 text-right ${row.debit ? 'text-red-600 font-semibold' : textMuted}`}>
                        {row.debit ? `$${row.debit.toFixed(2)}` : '-'}
                      </td>
                      <td className={`py-2 px-2 text-right ${row.credit ? 'text-green-600 font-semibold' : textMuted}`}>
                        {row.credit ? `$${row.credit.toFixed(2)}` : '-'}
                      </td>
                      <td className={`py-2 px-2 text-right font-bold ${titleColor}`}>
                        ${row.balance.toFixed(2)}
                      </td>
                    </tr>
                  ))}
                  {bankRows.length === 0 && (
                    <tr>
                      <td colSpan="6" className={`py-8 text-center ${textMuted}`}>
                        No bank transactions yet
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // USER MANAGER SCREEN (Owner only)
  if (showUserManager && currentUser && currentUser.role === 'owner') {
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-4xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>User Management</h1>
            <button
              onClick={() => setShowUserManager(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to Menu
            </button>
          </div>

          {/* Add New User */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Add New User</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <input
                type="text"
                value={newUserName}
                onChange={(e) => setNewUserName(e.target.value)}
                placeholder="Full Name"
                className={`px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
              />
              <input
                type="email"
                value={newUserEmail}
                onChange={(e) => setNewUserEmail(e.target.value)}
                placeholder="Email"
                className={`px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
              />
              <input
                type="password"
                value={newUserPassword}
                onChange={(e) => setNewUserPassword(sanitizePin(e.target.value))}
                inputMode="numeric"
                pattern="\\d{4}"
                maxLength={4}
                placeholder="4-digit PIN"
                className={`px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
              />
              <select
                value={newUserRole}
                onChange={(e) => setNewUserRole(e.target.value)}
                className={`px-3 py-2 border rounded ${inputBg} ${textPrimary}`}
              >
                <option value="user">User (POS & Debtors only)</option>
                <option value="owner">Owner (Full Access)</option>
              </select>
            </div>
            <button
              onClick={addUser}
              className="mt-4 px-6 py-2 bg-green-600 text-white rounded hover:bg-green-700"
            >
              Add User
            </button>
          </div>

          {/* Existing Users */}
          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Users ({accountUsers.length})</h2>
            <div className="space-y-3">
              {accountUsers.map(user => (
                <div
                  key={user.id}
                  className={`p-4 rounded-lg border ${darkMode ? 'border-gray-700 bg-gray-800' : 'border-gray-200 bg-white'}`}
                >
                  <div className="flex justify-between items-center">
                    <div className="flex-1">
                      <h3 className={`text-lg font-semibold ${textPrimary}`}>
                        {user.name}
                        {user.id === currentUser.id && (
                          <span className="ml-2 text-sm px-2 py-0.5 bg-indigo-600 text-white rounded">
                            You
                          </span>
                        )}
                      </h3>
                      <p className={`text-sm ${textSecondary}`}>{user.email}</p>
                      <p className={`text-xs ${textMuted}`}>
                        Role: {user.role === 'owner' ? 'Owner (Full Access)' : 'User (Limited Access)'}
                      </p>
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={() => {
                          setUserToDelete(user);
                          setShowDeleteUserModal(true);
                        }}
                        disabled={user.id === currentUser.id}
                        className={`px-4 py-2 rounded ${
                          user.id === currentUser.id
                            ? 'bg-gray-400 text-white cursor-not-allowed'
                            : 'bg-red-600 text-white hover:bg-red-700'
                        }`}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // Delete User Confirmation Modal
  if (showDeleteUserModal && userToDelete) {
    return (
      <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center p-4 z-50">
        <div className={`rounded-lg shadow-xl p-6 max-w-md w-full ${darkMode ? 'bg-gray-800' : 'bg-white'}`}>
          <h2 className={`text-2xl font-bold mb-4 text-red-600`}>Delete User?</h2>
          <p className={`mb-4 ${textPrimary}`}>
            Are you sure you want to delete user <span className="font-bold">"{userToDelete.name}"</span>?
          </p>
          <p className={`text-sm ${textMuted} mb-4`}>
            This action cannot be undone. The user will no longer be able to log in.
          </p>
          <div className="flex gap-2 justify-end">
            <button
              onClick={() => {
                setShowDeleteUserModal(false);
                setUserToDelete(null);
              }}
              className={`px-4 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              onClick={() => deleteUser(userToDelete.id)}
              className="px-4 py-2 bg-red-600 text-white rounded hover:bg-red-700"
            >
              Delete User
            </button>
          </div>
        </div>
      </div>
    );
  }

  // MAIN MENU SCREEN
  if (!showPOS && !showDebtors && !showSettings && !showShopManager && !showBank && !showUserManager) {
    // Show loading if no shop selected yet
    if (!currentShop) {
      return (
        <div className={`min-h-screen ${bgClass} flex items-center justify-center p-3 sm:p-4`}>
          <div className="max-w-md w-full text-center">
            <h1 className={`text-2xl sm:text-4xl font-bold mb-4 ${titleColor}`}>My Selen</h1>
            <p className={`${textSecondary} mb-6`}>Loading your shops...</p>
          </div>
        </div>
      );
    }

    return (
      <div className={`min-h-screen ${bgClass} flex items-center justify-center p-3 sm:p-4`}>
        <div className="max-w-md sm:max-w-2xl w-full">
          <h1 className={`text-3xl sm:text-5xl font-bold text-center mb-2 ${titleColor}`}>My Selen</h1>
          <p className={`text-center ${textSecondary} mb-2`}>
            Current Shop: <span className={`font-semibold ${textPrimary}`}>{currentShop.name}</span>
          </p>
          <p className={`text-center text-xs ${textMuted} mb-8`}>
            Logged in as {currentUser.name} ({currentUser.role === 'owner' ? 'Owner' : 'User'})
          </p>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <button
              onClick={() => setShowPOS(true)}
              className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105`}
            >
              <div className="text-center">
                <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>🏪</div>
                <h2 className={`text-2xl font-bold ${textPrimary}`}>POS</h2>
                <p className={`mt-1 text-sm ${textSecondary}`}>Point of Sale System</p>
              </div>
            </button>
            
            <button
              onClick={() => setShowDebtors(true)}
              className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105`}
            >
              <div className="text-center">
                <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>📊</div>
                <h2 className={`text-2xl font-bold ${textPrimary}`}>Debtors</h2>
                <p className={`mt-1 text-sm ${textSecondary}`}>Account Statements</p>
              </div>
            </button>
            
            {/* Bank - Only for owners */}
            {currentUser.role === 'owner' && (
              <button
                onClick={() => setShowBank(true)}
                className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105`}
              >
                <div className="text-center">
                  <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>🏦</div>
                  <h2 className={`text-2xl font-bold ${textPrimary}`}>Bank</h2>
                  <p className={`mt-1 text-sm ${textSecondary}`}>Bank Account Balance</p>
                </div>
              </button>
            )}
            
            {/* Shops - Only for owners */}
            {currentUser.role === 'owner' && (
              <button
                onClick={() => setShowShopManager(true)}
                className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105`}
              >
                <div className="text-center">
                  <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>🏬</div>
                  <h2 className={`text-2xl font-bold ${textPrimary}`}>Shops</h2>
                  <p className={`mt-1 text-sm ${textSecondary}`}>Manage Multiple Shops</p>
                </div>
              </button>
            )}
            
            {/* Users - Only for owners */}
            {currentUser.role === 'owner' && (
              <button
                onClick={() => setShowUserManager(true)}
                className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105`}
              >
                <div className="text-center">
                  <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>👥</div>
                  <h2 className={`text-2xl font-bold ${textPrimary}`}>Users</h2>
                  <p className={`mt-1 text-sm ${textSecondary}`}>Manage User Accounts</p>
                </div>
              </button>
            )}
            
            <button
              onClick={() => setShowSettings(true)}
              className={`${cardBg} p-8 rounded-lg shadow-xl hover:shadow-2xl transition-all md:transform md:hover:scale-105 ${currentUser.role === 'user' ? 'md:col-span-2' : ''}`}
            >
              <div className="text-center">
                <div className={`text-3xl sm:text-5xl mb-3 ${titleColor}`}>⚙️</div>
                <h2 className={`text-2xl font-bold ${textPrimary}`}>Settings</h2>
                <p className={`mt-1 text-sm ${textSecondary}`}>App Preferences</p>
              </div>
            </button>
          </div>
        </div>
      </div>
    );
  }

  // DEBTORS / ACCOUNT STATEMENTS VIEW
  if (showDebtors) {
    // Get all credit invoices grouped by customer
    const invoices = transactions.filter(tx => tx.paymentMethod === 'credit' && !tx.cancelled);
    const customerData = {};
    
    invoices.forEach(tx => {
      const customer = tx.customerName || 'Unnamed Customer';
      if (!customerData[customer]) {
        customerData[customer] = {
          name: customer,
          invoices: [],
          payments: [],
          totalAmount: 0,
          totalPaid: 0,
          totalOutstanding: 0
        };
      }
      
      customerData[customer].invoices.push(tx);
      customerData[customer].totalAmount += tx.total;
    });

    // Add payments to customer data
    payments.forEach(pmt => {
      if (customerData[pmt.customerName]) {
        customerData[pmt.customerName].payments.push(pmt);
        // Only count non-cancelled payments towards totalPaid
        if (!pmt.cancelled) {
          customerData[pmt.customerName].totalPaid += pmt.amountPaid;
        }
      }
    });

    // Calculate outstanding
    Object.values(customerData).forEach(customer => {
      customer.totalOutstanding = customer.totalAmount - customer.totalPaid;
    });
    
    // Filter customers based on debt status
    let filteredCustomers = Object.values(customerData);
    if (debtFilter === 'outstanding') {
      filteredCustomers = filteredCustomers.filter(c => c.totalOutstanding > 0);
    } else if (debtFilter === 'paid') {
      filteredCustomers = filteredCustomers.filter(c => c.totalOutstanding === 0);
    }
    
    // Sort customers
    const customers = filteredCustomers.sort((a, b) => {
      let aVal, bVal;
      
      switch(sortField) {
        case 'name':
          aVal = a.name.toLowerCase();
          bVal = b.name.toLowerCase();
          break;
        case 'invoices':
          aVal = a.invoices.length;
          bVal = b.invoices.length;
          break;
        case 'totalAmount':
          aVal = a.totalAmount;
          bVal = b.totalAmount;
          break;
        case 'totalPaid':
          aVal = a.totalPaid;
          bVal = b.totalPaid;
          break;
        case 'outstanding':
        default:
          aVal = a.totalOutstanding;
          bVal = b.totalOutstanding;
          break;
      }
      
      if (typeof aVal === 'string') {
        return sortDirection === 'asc' ? aVal.localeCompare(bVal) : bVal.localeCompare(aVal);
      } else {
        return sortDirection === 'asc' ? aVal - bVal : bVal - aVal;
      }
    });

    // Function to handle column header clicks for sorting
    const handleSort = (field) => {
      if (sortField === field) {
        setSortDirection(sortDirection === 'asc' ? 'desc' : 'asc');
      } else {
        setSortField(field);
        setSortDirection('desc');
      }
    };

    // Calculate running balance for payment display
    const calculatePaymentBalances = (customer) => {
      // Start with total invoiced amount
      let runningBalance = customer.totalAmount;
      
      // Sort payments by timestamp
      const sortedPayments = [...customer.payments].sort((a, b) => 
        new Date(a.timestamp) - new Date(b.timestamp)
      );
      
      // Calculate debt before and after for each payment
      return sortedPayments.map(payment => {
        const debtBefore = runningBalance;
        const debtAfter = payment.cancelled ? runningBalance : runningBalance - payment.amountPaid;
        
        // Update running balance (only if payment is not cancelled)
        if (!payment.cancelled) {
          runningBalance -= payment.amountPaid;
        }
        
        return {
          ...payment,
          displayDebtBefore: debtBefore,
          displayDebtAfter: debtAfter
        };
      });
    };

    // Define recordPayment inside Debtors component with access to customerData
    const recordPayment = async () => {
      if (!paymentAmount || parseFloat(paymentAmount) <= 0) {
        alert('Please enter a valid payment amount');
        return;
      }

      setIsProcessing(true);

      try {
        const customer = customerData[selectedCustomer];
        const amount = parseFloat(paymentAmount);
        
        if (amount > customer.totalOutstanding) {
          alert('Payment amount cannot exceed outstanding balance');
          setIsProcessing(false);
          return;
        }

        const timestamp = new Date().toISOString();
        const date = new Date();
        const receiptNumber = `${String(date.getFullYear()).slice(-2)}${String(date.getMonth() + 1).padStart(2, '0')}${String(date.getDate()).padStart(2, '0')}${String(payments.filter(p => new Date(p.timestamp).toDateString() === date.toDateString()).length + 1).padStart(4, '0')}`;

        const payment = {
          id: Date.now(),
          timestamp,
          customerName: selectedCustomer,
          debtBefore: customer.totalOutstanding,
          amountPaid: amount,
          debtAfter: customer.totalOutstanding - amount,
          receiptNumber,
          cancelled: false,
          editHistory: []
        };

        await storage.set(`${currentShop.id}-payment:${payment.id}`, JSON.stringify(payment));
        await loadShopData();
        
        setShowPaymentModal(false);
        setPaymentAmount('');
        alert('Payment recorded successfully!');
      } catch (error) {
        console.error('Error recording payment:', error);
        alert('Failed to record payment');
      } finally {
        setIsProcessing(false);
      }
    };

    // Save edited payment
    const saveEditedPayment = async () => {
      if (!editingPayment.amountPaid || parseFloat(editingPayment.amountPaid) <= 0) {
        alert('Please enter a valid payment amount');
        return;
      }

      setIsProcessing(true);

      try {
        const customer = customerData[editingPayment.customerName];
        const originalPayment = payments.find(p => p.id === editingPayment.id);
        
        // Recalculate debt values
        const debtBefore = customer.totalOutstanding + originalPayment.amountPaid;
        const amount = parseFloat(editingPayment.amountPaid);
        const debtAfter = debtBefore - amount;

        const editHistory = editingPayment.editHistory || [];
        const changes = [];

        if (originalPayment.amountPaid !== amount) {
          changes.push({
            field: 'Amount Paid',
            from: `$${originalPayment.amountPaid.toFixed(2)}`,
            to: `$${amount.toFixed(2)}`
          });
        }

        if (changes.length > 0) {
          editHistory.push({
            timestamp: new Date().toISOString(),
            changes,
            oldAmount: originalPayment.amountPaid,
            newAmount: amount
          });
        }

        const updatedPayment = {
          ...editingPayment,
          amountPaid: amount,
          debtBefore,
          debtAfter,
          editHistory
        };

        await storage.set(`${currentShop.id}-payment:${updatedPayment.id}`, JSON.stringify(updatedPayment));
        await loadShopData();
        setEditingPayment(null);
        setViewingPayment(updatedPayment);
        alert('Payment updated successfully!');
      } catch (error) {
        console.error('Error updating payment:', error);
        alert('Failed to update payment');
      } finally {
        setIsProcessing(false);
      }
    };

    // Cancel payment
    const cancelPayment = async (payment) => {
      setIsProcessing(true);

      try {
        const cancelledPayment = {
          ...payment,
          cancelled: true,
          cancelledAt: new Date().toISOString()
        };
        
        await storage.set(`${currentShop.id}-payment:${payment.id}`, JSON.stringify(cancelledPayment));
        await loadShopData();
        setViewingPayment(cancelledPayment);
        alert('Payment cancelled successfully!');
      } catch (error) {
        console.error('Error cancelling payment:', error);
        alert('Failed to cancel payment: ' + error.message);
      } finally {
        setIsProcessing(false);
      }
    };

    // Undo cancel payment
    const undoCancelPayment = async () => {
      setIsProcessing(true);

      try {
        const restoredPayment = {
          ...viewingPayment,
          cancelled: false,
          cancelledAt: null
        };

        await storage.set(`${currentShop.id}-payment:${restoredPayment.id}`, JSON.stringify(restoredPayment));
        await loadShopData();
        setViewingPayment(restoredPayment);
        alert('Payment restored successfully!');
      } catch (error) {
        console.error('Error restoring payment:', error);
        alert('Failed to restore payment: ' + error.message);
      } finally {
        setIsProcessing(false);
      }
    };

    // Edit payment view - MUST come before viewingPayment check
    if (editingPayment) {
      return (
        <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
          <div className="max-w-4xl mx-auto">
            <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
              <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Edit Payment</h1>
              <button
                onClick={() => {
                  setEditingPayment(null);
                  setViewingPayment(payments.find(p => p.id === editingPayment.id));
                }}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
              >
                ← Cancel
              </button>
            </div>

            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <div className="mb-4">
                <p className={`text-sm ${textSecondary} mb-2`}>Receipt Number: {editingPayment.receiptNumber}</p>
                <p className={`font-semibold ${textPrimary}`}>Customer: {editingPayment.customerName}</p>
              </div>

              <div className="space-y-4 mb-6">
                <div>
                  <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Amount Paid</label>
                  <input
                    type="number"
                    step="0.01"
                    value={editingPayment.amountPaid}
                    onChange={(e) => setEditingPayment({...editingPayment, amountPaid: parseFloat(e.target.value) || 0})}
                    className={`w-full px-3 py-2 border rounded ${inputBg}`}
                  />
                </div>
              </div>

              <div className="flex gap-2">
                <button
                  onClick={saveEditedPayment}
                  disabled={isProcessing}
                  className={`flex-1 py-2 rounded flex items-center justify-center gap-2 ${
                    isProcessing
                      ? 'bg-gray-400 cursor-not-allowed'
                      : 'bg-green-600 hover:bg-green-700'
                  } text-white`}
                >
                  {isProcessing ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                      Saving...
                    </>
                  ) : (
                    <>
                      <Save size={18} />
                      Save Changes
                    </>
                  )}
                </button>
                <button
                  onClick={() => {
                    setEditingPayment(null);
                    setViewingPayment(payments.find(p => p.id === editingPayment.id));
                  }}
                  disabled={isProcessing}
                  className={`flex-1 py-2 rounded ${darkMode ? 'bg-gray-700 hover:bg-gray-600' : 'bg-gray-300 hover:bg-gray-400'} ${textPrimary}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      );
    }
    
    // Payment details view
    if (viewingPayment) {
      const pmt = viewingPayment;
      
      return (
        <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
          <div className="max-w-4xl mx-auto">
            <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
              <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Payment Details</h1>
              <button
                onClick={() => setViewingPayment(null)}
                className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
              >
                ← Back
              </button>
            </div>

            {/* Payment Acknowledgment Modal */}
            {showPaymentAck && (
              <div className="fixed inset-0 bg-gray-900 bg-opacity-50 flex items-center justify-center p-4 z-50">
                <div className={`${cardBg} rounded-lg shadow-xl p-8 max-w-md w-full`}>
                  <div className="flex justify-between items-center mb-4">
                    <h2 className={`text-3xl font-bold ${darkMode ? 'text-green-400' : 'text-green-600'}`}>Payment Acknowledgment</h2>
                    <button onClick={() => setShowPaymentAck(false)} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
                      <X size={24} className={textPrimary} />
                    </button>
                  </div>

                  <div className={`border-b-2 border-dashed pb-4 mb-4 ${border}`}>
                    <p className={`text-center text-sm ${textSecondary}`}>Payment Received</p>
                    <p className={`text-center font-bold text-lg mt-2 ${textPrimary}`}>Receipt #: {pmt.receiptNumber}</p>
                    <p className={`text-center text-xs mt-2 ${textMuted}`}>
                      {new Date(pmt.timestamp).toLocaleString()}
                    </p>
                    <p className={`text-center font-semibold mt-2 text-lg ${textPrimary}`}>Customer: {pmt.customerName}</p>
                  </div>

                  <div className="space-y-2 mb-6">
                    <div className={`flex justify-between text-sm ${textPrimary}`}>
                      <span>BAL Balance:</span>
                      <span className="font-semibold text-red-600">${pmt.debtBefore.toFixed(2)}</span>
                    </div>
                    <div className={`flex justify-between text-sm ${textPrimary}`}>
                      <span className="font-bold">Amount Paid:</span>
                      <span className="font-bold text-green-600">${pmt.amountPaid.toFixed(2)}</span>
                    </div>
                    <div className={`flex justify-between text-sm ${textPrimary}`}>
                      <span>Remaining Balance:</span>
                      <span className="font-semibold text-red-600">${pmt.debtAfter.toFixed(2)}</span>
                    </div>
                  </div>

                  {pmt.cancelled && (
                    <div className="bg-red-50 border-2 border-red-300 rounded p-3 mb-4 text-center">
                      <p className="text-red-800 font-bold">CANCELLED</p>
                      <p className="text-red-600 text-xs">
                        {new Date(pmt.cancelledAt).toLocaleString()}
                      </p>
                    </div>
                  )}

                  <div className={`border-t-2 pt-4 text-center ${border}`}>
                    <p className={`text-sm ${textSecondary}`}>Thank you for your payment</p>
                  </div>
                </div>
              </div>
            )}

            <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
              <div className="mb-4">
                <p className={`text-sm ${textSecondary}`}>
                  {new Date(pmt.timestamp).toLocaleString()}
                </p>
                <p className={`font-semibold mt-1 ${textPrimary}`}>Receipt Number: {pmt.receiptNumber}</p>
                <p className={`font-semibold mt-1 ${textPrimary}`}>Customer: {pmt.customerName}</p>
                <div className="flex gap-2 mt-2">
                  {pmt.cancelled && (
                    <span className="px-2 py-1 rounded text-xs font-semibold bg-red-100 text-red-800">
                      CANCELLED
                    </span>
                  )}
                  {pmt.editHistory && pmt.editHistory.length > 0 && (
                    <span className="px-2 py-1 rounded text-xs font-semibold bg-yellow-100 text-yellow-800">
                      ✏️ EDITED ({pmt.editHistory.length})
                    </span>
                  )}
                </div>
              </div>
              
              <div className="mb-4">
                <h3 className={`font-semibold mb-2 ${textPrimary}`}>Payment Details:</h3>
                <div className={`flex justify-between py-2 border-b ${border} ${textPrimary} ${pmt.cancelled ? 'line-through opacity-60' : ''}`}>
                  <span>Outstanding Balance (Before Payment):</span>
                  <span className="font-semibold text-red-600">${pmt.debtBefore.toFixed(2)}</span>
                </div>
                <div className={`flex justify-between py-2 border-b ${border} ${textPrimary} ${pmt.cancelled ? 'line-through opacity-60' : ''}`}>
                  <span>Amount Paid:</span>
                  <span className="font-semibold text-green-600">${pmt.amountPaid.toFixed(2)}</span>
                </div>
                <div className={`flex justify-between py-2 font-bold text-lg ${textPrimary}`}>
                  <span>Remaining Balance:</span>
                  <span className="text-red-600">${pmt.debtAfter.toFixed(2)}</span>
                </div>
              </div>
              
              {pmt.editHistory && pmt.editHistory.length > 0 && (
                <div className={`mb-4 p-3 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-50'}`}>
                  <h3 className={`font-semibold mb-2 ${textPrimary}`}>Edit History:</h3>
                  {pmt.editHistory.map((edit, idx) => (
                    <div key={idx} className={`text-sm mb-3 pb-3 border-b last:border-b-0 ${border}`}>
                      <div className={`font-medium ${titleColor}`}>
                        Edit #{idx + 1} - {new Date(edit.timestamp).toLocaleString()}
                      </div>
                      <div className="ml-4 mt-1 space-y-1">
                        {edit.changes && edit.changes.map((change, cIdx) => (
                          <div key={cIdx} className={textSecondary}>
                            <span className="font-medium">{change.field}:</span>{' '}
                            <span className="line-through text-red-600">{change.from}</span>
                            {' → '}
                            <span className="text-green-600">{change.to}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              
              <div className="grid grid-cols-2 gap-2 mb-2">
                <button
                  onClick={() => setShowPaymentAck(true)}
                  className="bg-green-600 text-white py-2 rounded hover:bg-green-700"
                >
                  📄 View Payment Acknowledgment
                </button>
                <button
                  onClick={() => setEditingPayment(JSON.parse(JSON.stringify(pmt)))}
                  disabled={pmt.cancelled}
                  className={`${
                    pmt.cancelled
                      ? 'bg-gray-400 cursor-not-allowed'
                      : 'bg-indigo-600 hover:bg-indigo-700'
                  } text-white py-2 rounded flex items-center justify-center gap-2`}
                >
                  <Edit2 size={18} /> Edit
                </button>
                {pmt.cancelled && (
                  <button
                    onClick={undoCancelPayment}
                    disabled={isProcessing}
                    className={`col-span-2 py-2 rounded flex items-center justify-center gap-2 ${
                      isProcessing
                        ? 'bg-gray-400 text-white cursor-not-allowed'
                        : 'bg-blue-600 text-white hover:bg-blue-700'
                    }`}
                  >
                    {isProcessing ? (
                      <>
                        <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                        Restoring...
                      </>
                    ) : (
                      '↺ Undo Cancel'
                    )}
                  </button>
                )}
              </div>
              
              {!pmt.cancelled && (
                <button
                  onClick={() => cancelPayment(pmt)}
                  disabled={isProcessing}
                  className={`w-full py-2 rounded flex items-center justify-center gap-2 ${
                    isProcessing
                      ? 'bg-gray-400 text-white cursor-not-allowed'
                      : 'bg-red-600 text-white hover:bg-red-700'
                  }`}
                >
                  {isProcessing ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                      Cancelling...
                    </>
                  ) : (
                    'Cancel Payment'
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      );
    }
    
    if (selectedCustomer) {
      const customer = customerData[selectedCustomer];
      
      return (
        <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
          {/* Payment Modal */}
          {showPaymentModal && (
            <div className="min-h-screen bg-gray-900 bg-opacity-50 fixed inset-0 flex items-center justify-center p-4 z-50">
              <div className={`${cardBg} rounded-lg shadow-xl p-6 max-w-md w-full`}>
                <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
                  <h2 className={`text-2xl font-bold ${titleColor}`}>Record Payment</h2>
                  <button onClick={() => {
                    setShowPaymentModal(false);
                    setPaymentAmount('');
                  }} className={`p-2 rounded ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}>
                    <X size={24} className={textPrimary} />
                  </button>
                </div>
                
                <div className="mb-4">
                  <div className={`p-4 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-100'}`}>
                    <div className="flex justify-between mb-2">
                      <span className={textSecondary}>Customer:</span>
                      <span className={`font-semibold ${textPrimary}`}>{customer.name}</span>
                    </div>
                    <div className="flex justify-between mb-2">
                      <span className={textSecondary}>Total Outstanding:</span>
                      <span className={`font-semibold text-red-600`}>${customer.totalOutstanding.toFixed(2)}</span>
                    </div>
                  </div>
                </div>

                <div className="space-y-4">
                  <div>
                    <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>Amount to Pay</label>
                    <input
                      type="number"
                      step="0.01"
                      placeholder="0.00"
                      value={paymentAmount}
                      onChange={(e) => setPaymentAmount(e.target.value)}
                      className={`w-full px-3 py-2 border rounded ${inputBg}`}
                      autoFocus
                    />
                    <p className={`text-xs mt-1 ${textMuted}`}>
                      Maximum: ${customer.totalOutstanding.toFixed(2)}
                    </p>
                  </div>
                  
                  {paymentAmount && parseFloat(paymentAmount) > 0 && (
                    <div className={`p-3 rounded ${darkMode ? 'bg-green-900 bg-opacity-20' : 'bg-green-50'}`}>
                      <div className="flex justify-between">
                        <span className={textSecondary}>Remaining Balance:</span>
                        <span className={`font-semibold ${parseFloat(paymentAmount) <= customer.totalOutstanding ? 'text-green-600' : 'text-red-600'}`}>
                          ${(customer.totalOutstanding - parseFloat(paymentAmount)).toFixed(2)}
                        </span>
                      </div>
                    </div>
                  )}
                  
                  <div className="flex gap-2">
                    <button
                      onClick={recordPayment}
                      disabled={isProcessing || !paymentAmount || parseFloat(paymentAmount) <= 0}
                      className={`flex-1 py-2 rounded flex items-center justify-center gap-2 ${
                        isProcessing || !paymentAmount || parseFloat(paymentAmount) <= 0
                          ? 'bg-gray-400 text-white cursor-not-allowed'
                          : 'bg-green-600 text-white hover:bg-green-700'
                      }`}
                    >
                      {isProcessing ? (
                        <>
                          <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                          Processing...
                        </>
                      ) : (
                        '💰 Record Payment'
                      )}
                    </button>
                    <button
                      onClick={() => {
                        setShowPaymentModal(false);
                        setPaymentAmount('');
                      }}
                      disabled={isProcessing}
                      className={`flex-1 py-2 rounded ${darkMode ? 'bg-gray-700 text-white hover:bg-gray-600' : 'bg-gray-300 text-gray-800 hover:bg-gray-400'}`}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="max-w-7xl mx-auto">
            <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
              <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>{customer.name}</h1>
              <div className="flex gap-2">
                <button
                  onClick={() => setShowPaymentModal(true)}
                  className="px-4 py-2 bg-green-600 text-white rounded-lg shadow hover:bg-green-700"
                >
                  💰 Pay Debt
                </button>
                <button
                  onClick={() => setSelectedCustomer(null)}
                  className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
                >
                  ← Back to Debtors
                </button>
              </div>
            </div>

            <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
                <div>
                  <div className={textSecondary}>Total Debt</div>
                  <div className={`text-2xl font-bold ${textPrimary}`}>${customer.totalAmount.toFixed(2)}</div>
                </div>
                <div>
                  <div className={textSecondary}>Debt Paid</div>
                  <div className={`text-2xl font-bold text-green-600`}>${customer.totalPaid.toFixed(2)}</div>
                </div>
                <div>
                  <div className={textSecondary}>Debt Balance</div>
                  <div className={`text-2xl font-bold text-red-600`}>${customer.totalOutstanding.toFixed(2)}</div>
                </div>
              </div>
            </div>

            <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>INV</h2>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className={`border-b-2 ${border}`}>
                      <th className={`text-left py-2 px-2 ${textPrimary}`}>INV#</th>
                      <th className={`text-left py-2 px-2 ${textPrimary}`}>ITEM</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>QTY</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>AMNT</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>COST</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>BAL</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      let runningBalance = 0;
                      const rows = [];
                      
                      customer.invoices.forEach(invoice => {
                        invoice.items.forEach((item, itemIndex) => {
                          // Only add to running balance on the first item of each invoice
                          if (itemIndex === 0) {
                            runningBalance += invoice.total;
                          }
                          
                          rows.push(
                            <tr 
                              key={`${invoice.id}-${itemIndex}`}
                              onClick={() => setViewingTransaction(invoice)}
                              className={`border-b ${border} cursor-pointer ${hoverBg}`}
                            >
                              {itemIndex === 0 ? (
                                <td className={`py-2 px-2 ${textPrimary} font-semibold`} rowSpan={invoice.items.length}>
                                  {invoice.invoiceNumber}
                                </td>
                              ) : null}
                              <td className={`py-2 px-2 ${textPrimary}`}>{item.name}</td>
                              <td className={`py-2 px-2 text-right ${textPrimary}`}>{item.quantity}</td>
                              <td className={`py-2 px-2 text-right ${textPrimary}`}>${item.price.toFixed(2)}</td>
                              <td className={`py-2 px-2 text-right ${textPrimary}`}>${item.subtotal.toFixed(2)}</td>
                              {itemIndex === 0 ? (
                                <td className={`py-2 px-2 text-right font-bold text-red-600`} rowSpan={invoice.items.length}>
                                  ${runningBalance.toFixed(2)}
                                </td>
                              ) : null}
                            </tr>
                          );
                        });
                      });
                      
                      return rows;
                    })()}
                  </tbody>
                </table>
              </div>
            </div>

            <div className={`${cardBg} rounded-lg shadow-xl p-6 mt-6`}>
              <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Payment Acknowledgements</h2>
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr className={`border-b-2 ${border}`}>
                      <th className={`text-left py-2 px-2 ${textPrimary}`}>REC#</th>
                      <th className={`text-left py-2 px-2 ${textPrimary}`}>DATE</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>BEFO</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>PAID</th>
                      <th className={`text-right py-2 px-2 ${textPrimary}`}>BAL</th>
                      <th className={`text-center py-2 px-2 ${textPrimary}`}>STAT</th>
                    </tr>
                  </thead>
                  <tbody>
                    {calculatePaymentBalances(customer).map(payment => (
                      <tr 
                        key={payment.id}
                        onClick={() => setViewingPayment(payment)}
                        className={`border-b ${border} cursor-pointer ${hoverBg} ${payment.cancelled ? (darkMode ? 'bg-red-900 bg-opacity-20' : 'bg-red-50') : ''}`}
                      >
                        <td className={`py-2 px-2 ${textPrimary} ${payment.cancelled ? 'line-through' : ''}`}>
                          {payment.receiptNumber}
                        </td>
                        <td className={`py-2 px-2 ${textPrimary} ${payment.cancelled ? 'line-through' : ''}`}>
                          {new Date(payment.timestamp).toLocaleDateString()}
                        </td>
                        <td className={`py-2 px-2 text-right text-red-600 ${payment.cancelled ? 'line-through' : ''}`}>
                          ${payment.displayDebtBefore.toFixed(2)}
                        </td>
                        <td className={`py-2 px-2 text-right text-green-600 font-semibold ${payment.cancelled ? 'line-through' : ''}`}>
                          ${payment.amountPaid.toFixed(2)}
                        </td>
                        <td className={`py-2 px-2 text-right text-red-600 ${payment.cancelled ? 'line-through' : ''}`}>
                          ${payment.displayDebtAfter.toFixed(2)}
                        </td>
                        <td className={`py-2 px-2 text-center`}>
                          {payment.cancelled && (
                            <span className="px-2 py-1 rounded text-xs font-semibold bg-red-100 text-red-800">
                              CANCELLED
                            </span>
                          )}
                          {payment.editHistory.length > 0 && !payment.cancelled && (
                            <span className="px-2 py-1 rounded text-xs font-semibold bg-yellow-100 text-yellow-800">
                              EDITED
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {customer.payments.length === 0 && (
                      <tr>
                        <td colSpan="6" className={`py-8 text-center ${textMuted}`}>
                          No payments recorded yet
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      );
    }
    
    return (
      <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
        <div className="max-w-7xl mx-auto">
          <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-3 mb-6">
            <h1 className={`text-2xl sm:text-4xl font-bold ${titleColor}`}>Debtors - Account Statements</h1>
            <button
              onClick={() => setShowDebtors(false)}
              className={`px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow`}
            >
              ← Back to Menu
            </button>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
              <div>
                <div className={textSecondary}>Total Debtors</div>
                <div className={`text-2xl font-bold ${textPrimary}`}>{customers.length}</div>
              </div>
              <div>
                <div className={textSecondary}>Total Credit Sales</div>
                <div className={`text-2xl font-bold ${textPrimary}`}>${customers.reduce((sum, c) => sum + c.totalAmount, 0).toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Total Debt Paid</div>
                <div className={`text-2xl font-bold text-green-600`}>${customers.reduce((sum, c) => sum + c.totalPaid, 0).toFixed(2)}</div>
              </div>
              <div>
                <div className={textSecondary}>Total Debt Unpaid</div>
                <div className={`text-2xl font-bold text-red-600`}>${customers.reduce((sum, c) => sum + c.totalOutstanding, 0).toFixed(2)}</div>
              </div>
            </div>
          </div>

          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <div className="mb-4">
              <h2 className={`text-2xl font-semibold ${textPrimary}`}>Debtors</h2>
              <div className="flex gap-2 mt-3 flex-wrap">
                <button
                  onClick={() => setDebtFilter('all')}
                  className={`px-3 py-1 rounded text-sm font-medium ${
                    debtFilter === 'all'
                      ? 'bg-indigo-600 text-white'
                      : darkMode
                        ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                        : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                  }`}
                >
                  All
                </button>
                <button
                  onClick={() => setDebtFilter('outstanding')}
                  className={`px-3 py-1 rounded text-sm font-medium ${
                    debtFilter === 'outstanding'
                      ? 'bg-indigo-600 text-white'
                      : darkMode
                        ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                        : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                  }`}
                >
                  Unpaid Debt
                </button>
                <button
                  onClick={() => setDebtFilter('paid')}
                  className={`px-3 py-1 rounded text-sm font-medium ${
                    debtFilter === 'paid'
                      ? 'bg-indigo-600 text-white'
                      : darkMode
                        ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                        : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                  }`}
                >
                  No Debt
                </button>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className={`border-b-2 ${border}`}>
                    <th 
                      onClick={() => handleSort('name')}
                      className={`text-left py-2 px-2 ${textPrimary} cursor-pointer hover:bg-opacity-50 ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}
                    >
                      CUS {sortField === 'name' && (sortDirection === 'asc' ? '↑' : '↓')}
                    </th>
                    <th 
                      onClick={() => handleSort('invoices')}
                      className={`text-right py-2 px-2 ${textPrimary} cursor-pointer hover:bg-opacity-50 ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}
                    >
                      INV {sortField === 'invoices' && (sortDirection === 'asc' ? '↑' : '↓')}
                    </th>
                    <th 
                      onClick={() => handleSort('totalAmount')}
                      className={`text-right py-2 px-2 ${textPrimary} cursor-pointer hover:bg-opacity-50 ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}
                    >
                      AMNT {sortField === 'totalAmount' && (sortDirection === 'asc' ? '↑' : '↓')}
                    </th>
                    <th 
                      onClick={() => handleSort('totalPaid')}
                      className={`text-right py-2 px-2 ${textPrimary} cursor-pointer hover:bg-opacity-50 ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}
                    >
                      PAID {sortField === 'totalPaid' && (sortDirection === 'asc' ? '↑' : '↓')}
                    </th>
                    <th 
                      onClick={() => handleSort('outstanding')}
                      className={`text-right py-2 px-2 ${textPrimary} cursor-pointer hover:bg-opacity-50 ${darkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'}`}
                    >
                      BAL {sortField === 'outstanding' && (sortDirection === 'asc' ? '↑' : '↓')}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {customers.map(customer => (
                    <tr 
                      key={customer.name}
                      onClick={() => setSelectedCustomer(customer.name)}
                      className={`border-b ${border} cursor-pointer ${hoverBg}`}
                    >
                      <td className={`py-2 px-2 ${textPrimary} font-semibold`}>{customer.name}</td>
                      <td className={`py-2 px-2 text-right ${textPrimary}`}>{customer.invoices.length}</td>
                      <td className={`py-2 px-2 text-right ${textPrimary}`}>${customer.totalAmount.toFixed(2)}</td>
                      <td className={`py-2 px-2 text-right text-green-600`}>${customer.totalPaid.toFixed(2)}</td>
                      <td className={`py-2 px-2 text-right text-red-600 font-semibold`}>${customer.totalOutstanding.toFixed(2)}</td>
                    </tr>
                  ))}
                  {customers.length === 0 && (
                    <tr>
                      <td colSpan="5" className={`py-8 text-center ${textMuted}`}>
                        No credit invoices found. Create invoices in POS to see debtors.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // MAIN POS SCREEN
  if (!showPOS) return null;
  return (
    <div className={`min-h-screen ${bgClass} p-3 sm:p-4 pb-24 sm:pb-4`}>
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 mb-6">
          <h1 className={`text-2xl sm:text-4xl font-bold ${darkMode ? 'text-indigo-400' : 'text-indigo-600'}`}>POS</h1>
          <div className="w-full sm:w-auto">
            <button
              onClick={() => setShowPOS(false)}
              className={`w-full px-4 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all text-sm font-medium`}
            >
              ← Back to Menu
            </button>
            <div className="flex gap-1.5 flex-wrap mt-2">
              <button
                onClick={() => setShowReceiptsView(true)}
                className={`px-3 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all flex items-center gap-1.5 text-sm font-medium`}
              >
                <Receipt size={18} />
                REC
              </button>
              <button
                onClick={() => setShowInvoicesView(true)}
                className={`px-3 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all flex items-center gap-1.5 text-sm font-medium`}
              >
                <FileText size={18} />
                INV
              </button>
              <button
                onClick={() => setShowTransactions(true)}
                className={`px-3 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all flex items-center gap-1.5 text-sm font-medium`}
              >
                <List size={18} />
                TRN
              </button>
              <button
                onClick={() => setShowItemManager(true)}
                className={`px-3 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all flex items-center gap-1.5 text-sm font-medium`}
              >
                <Package size={18} />
                ITEM
              </button>
              <button
                onClick={() => setShowCalendar(true)}
                className={`px-3 py-2 ${btnBg} ${btnText} rounded-lg shadow transition-all flex items-center gap-1.5 text-sm font-medium`}
              >
                <Calendar size={18} />
                CAL
              </button>
            </div>
          </div>
        </div>

        {/* Items Grid */}
        <div className={`${cardBg} rounded-lg shadow-xl p-6 mb-6`}>
          <div className="flex justify-between items-center mb-4">
            <h2 className={`text-2xl font-semibold ${textPrimary}`}>Transaction</h2>
            <div className="flex gap-2 flex-wrap">
              {['all', ...new Set(items.map(i => i.category))].map(cat => (
                <button
                  key={cat}
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-3 py-1 rounded text-sm font-medium ${
                    categoryFilter === cat
                      ? 'bg-indigo-600 text-white'
                      : darkMode
                        ? 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                        : 'bg-gray-200 text-gray-700 hover:bg-gray-300'
                  }`}
                >
                  {cat === 'all' ? 'All' : cat}
                </button>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6 gap-3">
            {/* New Quick Item Button */}
            <button
              onClick={() => setShowQuickItem(true)}
              className="bg-green-500 text-white p-4 rounded-lg hover:bg-green-600 transition-colors border-2 border-dashed border-green-300"
            >
              <div className="font-bold text-lg">+ New</div>
              <div className="text-sm">Quick Sale</div>
              <div className="text-xs opacity-75">One-time item</div>
            </button>
            
            {/* Cash In/Out Button */}
            <button
              onClick={() => setShowCashModal(true)}
              className="bg-emerald-500 text-white p-4 rounded-lg hover:bg-emerald-600 transition-colors border-2 border-dashed border-emerald-300"
            >
              <div className="font-bold text-lg">💵 Cash</div>
              <div className="text-sm">In/Out</div>
              <div className="text-xs opacity-75">Record cash</div>
            </button>
            
            {/* Regular Items */}
            {items
              .filter(item => categoryFilter === 'all' || item.category === categoryFilter)
              .map(item => (
                <button
                  key={item.id}
                  onClick={() => addToSale(item)}
                  className="text-white p-4 rounded-lg transition-colors shadow-md"
                  style={{ 
                    backgroundColor: item.color || '#6366f1',
                    ':hover': { filter: 'brightness(0.9)' }
                  }}
                  onMouseEnter={(e) => e.currentTarget.style.filter = 'brightness(0.9)'}
                  onMouseLeave={(e) => e.currentTarget.style.filter = 'brightness(1)'}
                >
                  <div className="font-bold text-lg">{item.name}</div>
                  <div className="text-sm">${item.price.toFixed(2)}</div>
                  <div className="text-xs opacity-75">{item.category}</div>
                </button>
              ))}
          </div>
          {items.length === 0 && (
            <p className={`${textMuted} text-center py-8`}>
              No items yet. Click "Manage Items" to add items.
            </p>
          )}
        </div>

        {/* Current Sale */}
        {currentSale.length > 0 && (
          <div className={`${cardBg} rounded-lg shadow-xl p-6`}>
            <h2 className={`text-2xl font-semibold mb-4 ${textPrimary}`}>Current Sale</h2>
            
            <div className="space-y-2 mb-4">
              {currentSale.map(item => (
                <div key={item.id} className={`flex justify-between items-center p-3 rounded ${darkMode ? 'bg-gray-700' : 'bg-gray-50'}`}>
                  <span className={`font-medium ${textPrimary}`}>{item.name}</span>
                  <div className="flex items-center gap-3">
                    <button
                      onClick={() => updateQuantity(item.id, item.quantity - 1)}
                      className={`w-8 h-8 rounded ${darkMode ? 'bg-gray-600 hover:bg-gray-500' : 'bg-gray-300 hover:bg-gray-400'} ${textPrimary}`}
                    >
                      -
                    </button>
                    <span className={`w-12 text-center font-semibold ${textPrimary}`}>{item.quantity}</span>
                    <button
                      onClick={() => updateQuantity(item.id, item.quantity + 1)}
                      className={`w-8 h-8 rounded ${darkMode ? 'bg-gray-600 hover:bg-gray-500' : 'bg-gray-300 hover:bg-gray-400'} ${textPrimary}`}
                    >
                      +
                    </button>
                    <span className={`w-24 text-right font-bold ${textPrimary}`}>${(item.price * item.quantity).toFixed(2)}</span>
                  </div>
                </div>
              ))}
            </div>
            
            <div className="mb-4">
              <label className={`block text-sm font-medium mb-1 ${textPrimary}`}>
                Customer Name {paymentMethod === 'credit' && <span className="text-red-600">*</span>}
              </label>
              <input
                type="text"
                value={customerName}
                onChange={(e) => setCustomerName(e.target.value)}
                placeholder={paymentMethod === 'credit' ? 'Required for credit sales' : 'Optional'}
                className={`w-full px-3 py-2 border rounded ${darkMode ? 'bg-gray-700 border-gray-600 text-white' : 'bg-white border-gray-300'}`}
              />
            </div>
            
            <div className="mb-4">
              <div className={`text-3xl font-bold mb-4 ${darkMode ? 'text-indigo-400' : 'text-indigo-600'}`}>
                Total: ${currentSale.reduce((sum, i) => sum + (i.price * i.quantity), 0).toFixed(2)}
              </div>
            </div>
            
            <div className="flex gap-2 mb-4">
              <button
                onClick={() => setPaymentMethod('cash')}
                className={`flex-1 py-3 rounded font-semibold ${
                  paymentMethod === 'cash' 
                    ? 'bg-indigo-600 text-white' 
                    : darkMode 
                      ? 'bg-gray-700 text-gray-300' 
                      : 'bg-gray-200 text-gray-800'
                }`}
              >
                Cash
              </button>
              <button
                onClick={() => setPaymentMethod('credit')}
                className={`flex-1 py-3 rounded font-semibold ${
                  paymentMethod === 'credit' 
                    ? 'bg-indigo-600 text-white' 
                    : darkMode 
                      ? 'bg-gray-700 text-gray-300' 
                      : 'bg-gray-200 text-gray-800'
                }`}
              >
                Credit
              </button>
            </div>
            
            <button
              onClick={completeSale}
              disabled={isProcessing}
              className={`w-full py-4 rounded-lg font-bold text-lg flex items-center justify-center gap-2 ${
                isProcessing 
                  ? 'bg-gray-400 cursor-not-allowed' 
                  : 'bg-green-600 hover:bg-green-700 text-white'
              }`}
            >
              {isProcessing ? (
                <>
                  <div className="w-5 h-5 border-2 border-white border-t-transparent rounded-full animate-spin"></div>
                  Processing...
                </>
              ) : (
                'Complete Sale'
              )}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
