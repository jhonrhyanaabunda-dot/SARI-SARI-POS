/* =====================================================
   Sari² Store POS — App Logic
   ===================================================== */

const LOGIN_PAGE = "login.html";
const HOME_PAGE = "home.html";
const SESSION_HOURS = 8;
const VAT_RATE = 0.12;        // 12% VAT shown as inclusive on receipts; set to 0 to hide the breakdown
const MAX_LOGIN_TRIES = 5;    // failed attempts before a temporary lockout
const LOCK_MINUTES = 1;       // how long the login stays locked after too many tries
const SALES_PAGE = 25;        // sales rows shown per "page" in Sales History

/* ---------- Helpers ---------- */
const peso = (n) => "₱" + Number(n || 0).toLocaleString("en-PH", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const $ = (id) => document.getElementById(id);
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const debounce = (fn, ms = 200) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;

// Wrap every localStorage write so a full quota fails loudly instead of silently dropping data.
function safeSave(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch (err) {
    toast("Storage is full — export a backup and remove old sales", "error");
    return false;
  }
}

/* ---------- Store settings (configurable) ---------- */
const DEFAULT_SETTINGS = { storeName: "Sari² Store", lowStock: 5, receiptFooter: "Salamat po! 🙏", storeAddress: "", storeContact: "", storeTin: "", autoBackupDays: 7 };
let settings = Object.assign({}, DEFAULT_SETTINGS, JSON.parse(localStorage.getItem("settings") || "null") || {});
let LOW_STOCK = Number(settings.lowStock) > 0 ? Number(settings.lowStock) : 5;
const storeName = () => (settings.storeName || "").trim() || "Sari² Store";

/* ---------- Theme (light / dark) ---------- */
function applyTheme(t) { document.documentElement.setAttribute("data-theme", t === "dark" ? "dark" : "light"); }
function toggleTheme() {
  const next = localStorage.getItem("theme") === "dark" ? "light" : "dark";
  localStorage.setItem("theme", next);
  applyTheme(next);
}
applyTheme(localStorage.getItem("theme") || "light");

async function sha256(text) {
  if (window.crypto && window.crypto.subtle) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  // Fallback (non-cryptographic) for contexts without SubtleCrypto — still avoids plaintext storage.
  let h1 = 0x811c9dc5, h2 = 0xc2b2ae35;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ c, 0x85ebca77);
  }
  return "fb" + (h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0");
}

function toast(message, type = "") {
  const wrap = $("toastWrap");
  if (!wrap) { alert(message); return; }
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateX(20px)";
    el.style.transition = "all .25s ease";
    setTimeout(() => el.remove(), 250);
  }, 2400);
}

/* ---------- Modal system ---------- */
let lastFocused = null;
const modalFocusables = (modal) =>
  Array.from(modal.querySelectorAll('input,select,textarea,button,[href],[tabindex]:not([tabindex="-1"])'))
    .filter((el) => !el.disabled && el.offsetParent !== null);

function openModal(html) {
  const root = $("modalRoot");
  if (!root) return;
  lastFocused = document.activeElement;
  root.innerHTML = `<div class="modal-overlay" onclick="if(event.target===this)closeModal()">
    <div class="modal" role="dialog" aria-modal="true">${html}</div></div>`;
  root.classList.add("show");
  const modal = root.querySelector(".modal");
  // Prefer an explicit autofocus, then the first form field, then any focusable.
  const first = modal && (modal.querySelector("[autofocus]")
    || modal.querySelector("input,select,textarea")
    || modalFocusables(modal)[0]);
  if (first) first.focus();
}
let onModalClose = null;   // optional cleanup run when the current modal closes (e.g. stop camera)
function closeModal() {
  const root = $("modalRoot");
  if (!root) return;
  if (typeof onModalClose === "function") { try { onModalClose(); } catch {} onModalClose = null; }
  root.classList.remove("show");
  root.innerHTML = "";
  if (lastFocused && typeof lastFocused.focus === "function") lastFocused.focus();
  lastFocused = null;
}
document.addEventListener("keydown", (e) => {
  const root = $("modalRoot");
  const open = root && root.classList.contains("show");
  if (!open) return;
  if (e.key === "Escape") return closeModal();
  if (e.key === "Tab") {
    // Keep keyboard focus inside the open dialog.
    const modal = root.querySelector(".modal");
    if (!modal) return;
    const f = modalFocusables(modal);
    if (f.length === 0) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
  // Enter inside a text field triggers the dialog's primary action.
  if (e.key === "Enter") {
    const ae = document.activeElement;
    if (ae && ae.tagName === "INPUT") {
      const action = root.querySelector(".modal-foot button:not(.btn-ghost)");
      if (action) { e.preventDefault(); action.click(); }
    }
  }
});

/* =====================================================
   AUTH  (#1 security)
   ===================================================== */
const saveUsers = (users) => safeSave("users", users);
const genSalt = () => uid() + uid();
const hashPw = (pass, salt) => sha256(salt + ":" + pass);

// Verify a password against a user record. Records created before salting are
// stored unsalted; we still accept them so old data keeps working.
async function verifyUser(u, pass) {
  if (u.salt) return u.hash === (await hashPw(pass, u.salt));
  return u.hash === (await sha256(pass));
}

async function ensureSeedUser() {
  let users = JSON.parse(localStorage.getItem("users") || "null");
  if (!users || users.length === 0) {
    const salt = genSalt();
    users = [{ username: "admin", salt, hash: await hashPw("1234", salt), role: "Store Owner" }];
    saveUsers(users);
  }
  return users;
}

/* ---------- Login throttling ---------- */
function loginLockRemaining() {
  const lock = JSON.parse(localStorage.getItem("loginLock") || "null");
  if (lock && lock.until && lock.until > Date.now()) return Math.ceil((lock.until - Date.now()) / 1000);
  return 0;
}
function registerFailedLogin() {
  const lock = JSON.parse(localStorage.getItem("loginLock") || "null") || { tries: 0, until: 0 };
  lock.tries = (lock.tries || 0) + 1;
  if (lock.tries >= MAX_LOGIN_TRIES) { lock.until = Date.now() + LOCK_MINUTES * 60000; lock.tries = 0; }
  localStorage.setItem("loginLock", JSON.stringify(lock));
}
const clearLoginLock = () => localStorage.removeItem("loginLock");

// Show a ticking "try again in Ns" message and disable the button while locked.
let lockTimer = null;
function showLockCountdown(err) {
  const btn = $("loginBtn");
  if (lockTimer) clearInterval(lockTimer);
  const tick = () => {
    const left = loginLockRemaining();
    if (left <= 0) {
      clearInterval(lockTimer); lockTimer = null;
      if (err) err.innerText = "";
      if (btn) btn.disabled = false;
      return;
    }
    if (err) err.innerText = `Too many attempts. Try again in ${left}s.`;
    if (btn) btn.disabled = true;
  };
  tick();
  lockTimer = setInterval(tick, 1000);
}

async function login() {
  const user = $("username").value.trim();
  const pass = $("password").value;
  const err = $("error");

  if (loginLockRemaining()) return showLockCountdown(err);

  const users = await ensureSeedUser();
  let match = null;
  for (const u of users) {
    if (u.username.toLowerCase() === user.toLowerCase() && (await verifyUser(u, pass))) { match = u; break; }
  }

  if (match) {
    clearLoginLock();
    // Transparently upgrade legacy unsalted accounts on a successful sign-in.
    if (!match.salt) { match.salt = genSalt(); match.hash = await hashPw(pass, match.salt); saveUsers(users); }
    const session = { user: match.username, role: match.role || "Cashier", expires: Date.now() + SESSION_HOURS * 3600e3 };
    localStorage.setItem("session", JSON.stringify(session));
    window.location.href = HOME_PAGE;
  } else {
    registerFailedLogin();
    if (loginLockRemaining()) showLockCountdown(err);
    else if (err) err.innerText = "Invalid username or password.";
  }
}

function currentSession() {
  const s = JSON.parse(localStorage.getItem("session") || "null");
  if (!s || !s.expires || s.expires < Date.now()) return null;
  return s;
}

function logout() {
  if (typeof cart !== "undefined" && cart.length > 0 && !confirm("You still have items in the cart. Log out anyway?")) return;
  localStorage.removeItem("session");
  window.location.href = LOGIN_PAGE;
}

// Protect the home page (runs immediately)
if (window.location.pathname.includes("home.html") && !currentSession()) {
  window.location.href = LOGIN_PAGE;
}

async function changePassword() {
  const session = currentSession();
  if (!session) { toast("Session expired — please log in again", "error"); return logout(); }

  const cur = $("pwCurrent").value;
  const next = $("pwNew").value;
  const conf = $("pwConfirm").value;
  if (!next || next.length < 4) return toast("New password must be at least 4 characters", "error");
  if (next !== conf) return toast("New passwords do not match", "error");

  const users = JSON.parse(localStorage.getItem("users")) || [];
  const u = users.find((x) => x.username === session.user);
  if (!u || !(await verifyUser(u, cur))) return toast("Current password is incorrect", "error");

  u.salt = genSalt();
  u.hash = await hashPw(next, u.salt);
  saveUsers(users);
  $("pwCurrent").value = $("pwNew").value = $("pwConfirm").value = "";
  toast("Password updated", "success");
}

/* ---------- Roles & user management ---------- */
const OWNER_ROLE = "Store Owner";
const isOwner = () => (currentSession()?.role || "") === OWNER_ROLE;
// Views only the owner may open; cashiers are limited to day-to-day selling.
const OWNER_ONLY_VIEWS = ["dashboard", "inventory", "reports", "settings"];

// Hide owner-only navigation and profit/cost figures from cashiers.
function applyRoleGating() {
  const owner = isOwner();
  document.querySelectorAll(".nav-item[data-view]").forEach((n) => {
    if (OWNER_ONLY_VIEWS.includes(n.dataset.view)) n.style.display = owner ? "" : "none";
  });
  document.body.classList.toggle("role-cashier", !owner);
}

async function addUser() {
  if (!isOwner()) return toast("Only the owner can add users", "error");
  const name = ($("newUserName").value || "").trim();
  const pass = $("newUserPass").value;
  const role = $("newUserRole").value || "Cashier";
  if (!name) return toast("Enter a username", "error");
  if (/['"\\<>]/.test(name)) return toast("Username can't contain quotes or angle brackets", "error");
  if (!pass || pass.length < 4) return toast("Password must be at least 4 characters", "error");
  const users = JSON.parse(localStorage.getItem("users")) || [];
  if (users.some((u) => u.username.toLowerCase() === name.toLowerCase())) return toast("That username already exists", "error");
  const salt = genSalt();
  users.push({ username: name, salt, hash: await hashPw(pass, salt), role });
  saveUsers(users);
  $("newUserName").value = $("newUserPass").value = "";
  renderUsers();
  toast("Added " + name, "success");
}

function deleteUser(username) {
  if (!isOwner()) return;
  let users = JSON.parse(localStorage.getItem("users")) || [];
  if (users.filter((u) => u.role === OWNER_ROLE).length <= 1 && users.find((u) => u.username === username)?.role === OWNER_ROLE) {
    return toast("Cannot remove the last owner", "error");
  }
  if (username === currentSession()?.user) return toast("You cannot remove your own account", "error");
  users = users.filter((u) => u.username !== username);
  saveUsers(users);
  renderUsers();
  toast("Removed " + username);
}

function renderUsers() {
  const box = $("userList");
  if (!box) return;
  const users = JSON.parse(localStorage.getItem("users")) || [];
  box.innerHTML = users
    .map((u) => `<div class="user-row">
      <div><strong>${esc(u.username)}</strong> <span class="muted-sm">${esc(u.role || "Cashier")}</span></div>
      ${u.username === currentSession()?.user ? `<span class="muted-sm">you</span>`
        : `<button class="btn btn-danger btn-icon" onclick="deleteUser('${esc(u.username)}')" title="Remove">✕</button>`}
    </div>`)
    .join("");
}

/* =====================================================
   DATA  (#6 barcode, #7 categories)
   ===================================================== */
const ICONS = { Drinks: "🥤", Noodles: "🍜", Snacks: "🍿", Coffee: "☕", Bakery: "🍞", Tobacco: "🚬", Household: "🧼", Other: "🛒" };
const iconFor = (cat) => ICONS[cat] || ICONS.Other;

const SEED_PRODUCTS = [
  { name: "Coke Mismo", price: 20, cost: 16, stock: 48, category: "Drinks", barcode: "4800001000017" },
  { name: "Lucky Me Pancit Canton", price: 16, cost: 13, stock: 60, category: "Noodles", barcode: "4800001000024" },
  { name: "Skyflakes", price: 9, cost: 7, stock: 35, category: "Snacks", barcode: "4800001000031" },
  { name: "Kopiko Brown 3in1", price: 8, cost: 6, stock: 12, category: "Coffee", barcode: "4800001000048" },
  { name: "Piattos", price: 25, cost: 20, stock: 4, category: "Snacks", barcode: "4800001000055" },
  { name: "Pandesal", price: 5, cost: 3.5, stock: 80, category: "Bakery", barcode: "4800001000062" },
  { name: "Marlboro Stick", price: 8, cost: 6.5, stock: 0, category: "Tobacco", barcode: "4800001000079" },
  { name: "Tide Powder Sachet", price: 12, cost: 9.5, stock: 24, category: "Household", barcode: "4800001000086" },
  { name: "Bottled Water 500ml", price: 15, cost: 10, stock: 30, category: "Drinks", barcode: "4800001000093" },
  { name: "Chippy BBQ", price: 14, cost: 11, stock: 18, category: "Snacks", barcode: "4800001000109" },
];

// Backfill/repair product records (used for both saved data and imports).
function normalizeInventory(list) {
  (list || []).forEach((p) => {
    if (!p.id) p.id = uid();
    if (!p.category) p.category = "Other";
    if (!p.icon) p.icon = iconFor(p.category);
    if (p.barcode === undefined) p.barcode = "";
    if (p.supplier === undefined) p.supplier = "";
    if (!p.unit) p.unit = "pc";                 // base unit stock is tracked in
    p.price = Number(p.price) || 0;
    p.cost = Number(p.cost) || 0;
    p.stock = Number(p.stock) || 0;
    // Optional alternate selling unit (e.g. a "Pack" of 12 base pieces).
    if (p.altUnit && typeof p.altUnit === "object" && p.altUnit.name) {
      p.altUnit = {
        name: String(p.altUnit.name).trim() || "Pack",
        size: Math.max(1, Math.floor(Number(p.altUnit.size) || 1)),
        price: Number(p.altUnit.price) || 0,
      };
    } else {
      p.altUnit = null;
    }
  });
  return list;
}
function normalizeCustomers(list) {
  (list || []).forEach((c) => {
    if (!c.id) c.id = uid();
    if (!Array.isArray(c.history)) c.history = [];
    c.balance = Number(c.balance) || 0;
    if (c.phone === undefined) c.phone = "";
    if (c.dueDate === undefined) c.dueDate = "";   // optional YYYY-MM-DD payment due date
    c.creditLimit = Number(c.creditLimit) || 0;    // 0 = no limit
  });
  return list;
}

// Backfill sale line-items created before they carried product IDs / unit sizes,
// so void, refund and reporting can match on a stable ID rather than the name.
function normalizeSales(list) {
  (list || []).forEach((s) => {
    (s.items || []).forEach((it) => {
      if (!it.id) { const p = inventory.find((x) => x.name === it.name); if (p) it.id = p.id; }
      if (!it.size) it.size = 1;
    });
    (s.refunds || []).forEach((r) => (r.items || []).forEach((it) => { if (!it.size) it.size = 1; }));
  });
  return list;
}

// Resolve the product a sale line refers to: prefer the stored ID, fall back to name.
const productForItem = (it) => (it.id && findProduct(it.id)) || inventory.find((x) => x.name === it.name) || null;

let inventory = JSON.parse(localStorage.getItem("inventory")) || [];
if (inventory.length === 0) {
  inventory = SEED_PRODUCTS.map((p) => ({ id: uid(), icon: iconFor(p.category), ...p }));
  saveInventory();
}
normalizeInventory(inventory);
saveInventory();

let sales = normalizeSales(JSON.parse(localStorage.getItem("sales")) || []);
let customers = normalizeCustomers(JSON.parse(localStorage.getItem("customers")) || []);

function saveInventory() { safeSave("inventory", inventory); }
function saveSales() { safeSave("sales", sales); }
function saveCustomers() { safeSave("customers", customers); }

const findProduct = (id) => inventory.find((p) => p.id === id);

function stockStatus(stock) {
  const s = Number(stock);
  if (s <= 0) return { label: "Out of stock", cls: "badge-out" };
  if (s <= LOW_STOCK) return { label: "Low stock", cls: "badge-low" };
  return { label: "In stock", cls: "badge-ok" };
}

const categories = () => ["All", ...Array.from(new Set(inventory.map((p) => p.category))).sort()];

/* =====================================================
   VIEW ROUTING
   ===================================================== */
const VIEW_TITLES = { sell: "Sell", dashboard: "Dashboard", inventory: "Inventory", stocks: "Restock", sales: "Sales History", utang: "Utang (Credit)", reports: "Reports", settings: "Settings" };

function setView(view) {
  // Cashiers can't open owner-only views (e.g. via a stale active state).
  if (OWNER_ONLY_VIEWS.includes(view) && !isOwner()) view = "sell";
  document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
  $("view-" + view)?.classList.remove("hidden");
  document.querySelectorAll(".nav-item[data-view]").forEach((n) => n.classList.toggle("active", n.dataset.view === view));
  if ($("viewTitle")) $("viewTitle").textContent = VIEW_TITLES[view] || view;

  if (view === "dashboard") renderDashboard();
  if (view === "inventory") displayInventory();
  if (view === "stocks") renderStocks();
  if (view === "sell") { renderCategoryChips(); renderProducts(); }
  if (view === "sales") renderSales();
  if (view === "utang") renderUtang();
  if (view === "reports") renderReports();
  if (view === "settings") renderSettings();
  closeSidebar();
}

/* ---------- Sidebar (mobile) ---------- */
function toggleSidebar() { $("sidebar")?.classList.toggle("open"); $("backdrop")?.classList.toggle("show"); }
function closeSidebar() { $("sidebar")?.classList.remove("open"); $("backdrop")?.classList.remove("show"); }

/* =====================================================
   SELL  (#7 category filter, #6 barcode scan)
   ===================================================== */
let activeCategory = "All";

function renderCategoryChips() {
  const wrap = $("categoryChips");
  if (!wrap) return;
  wrap.innerHTML = categories()
    .map((c) => `<button class="chip ${c === activeCategory ? "active" : ""}" data-cat="${esc(c)}">${esc(c)}</button>`)
    .join("");
}
function setCategory(c) { activeCategory = c; renderCategoryChips(); renderProducts(); }

function renderProducts() {
  const grid = $("productGrid");
  if (!grid) return;
  const q = ($("productSearch")?.value || "").toLowerCase().trim();
  const list = inventory.filter((p) => {
    const catOk = activeCategory === "All" || p.category === activeCategory;
    const qOk = !q || p.name.toLowerCase().includes(q) || (p.barcode || "").includes(q);
    return catOk && qOk;
  });

  if (list.length === 0) {
    grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1">No products found.</div>`;
    return;
  }

  grid.innerHTML = list
    .map((p) => {
      const out = p.stock <= 0;
      const alt = p.altUnit;
      // When a product also sells in a bigger unit, show a small "+Pack" action.
      const altBtn = (alt && !out)
        ? `<button class="product-alt" title="Add 1 ${esc(alt.name)} (${alt.size} ${esc(p.unit)})"
             onclick="event.stopPropagation();addToCart('${p.id}','alt')">+${esc(alt.name)} ${peso(alt.price)}</button>`
        : "";
      return `<div class="product ${out ? "is-out" : ""}" ${out ? "" : `onclick="addToCart('${p.id}','base')"`} ${out ? "aria-disabled='true'" : ""}>
          <div class="product-thumb">${p.icon}</div>
          <div class="product-name">${esc(p.name)}</div>
          <div class="product-meta">
            <span class="product-price">${peso(p.price)}</span>
            <span class="product-stock">${out ? "Out" : p.stock + " " + esc(p.unit)}</span>
          </div>
          ${altBtn}
        </div>`;
    })
    .join("");
}

// Barcode scanner: Enter on the search box matches an exact barcode and adds to cart
function onSearchKey(e) {
  if (e.key !== "Enter") return;
  const q = ($("productSearch").value || "").trim();
  if (!q) return;
  let hit = inventory.find((p) => p.barcode && p.barcode === q);
  if (!hit) {
    const matches = inventory.filter((p) => p.name.toLowerCase().includes(q.toLowerCase()));
    if (matches.length === 1) hit = matches[0];
  }
  if (hit) {
    addToCart(hit.id);
    $("productSearch").value = "";
    renderProducts();
  }
}

/* ---------- #2 Camera barcode scanning (BarcodeDetector) ---------- */
function scannerSupported() {
  return "BarcodeDetector" in window && navigator.mediaDevices && navigator.mediaDevices.getUserMedia;
}

async function startScanner() {
  if (!scannerSupported()) {
    return toast("Camera scanning isn't supported on this device — use a USB scanner or type the barcode", "error");
  }
  let stream = null, raf = 0, stopped = false, lastHit = 0;
  openModal(`
    <div class="modal-head"><h3>Scan Barcode</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="scanner"><video id="scanVideo" playsinline muted></video><div class="scanner-frame"></div></div>
      <p class="hint-text" id="scanHint">Point the camera at a barcode…</p>
    </div>
    <div class="modal-foot"><button class="btn btn-ghost" onclick="closeModal()">Cancel</button></div>`);

  const stop = () => {
    stopped = true;
    if (raf) cancelAnimationFrame(raf);
    if (stream) stream.getTracks().forEach((t) => t.stop());
  };
  onModalClose = stop;

  try {
    const detector = new window.BarcodeDetector({
      formats: ["ean_13", "ean_8", "upc_a", "upc_e", "code_128", "code_39", "qr_code", "itf"],
    });
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    const video = $("scanVideo");
    if (!video) return stop();
    video.srcObject = stream;
    await video.play();

    const tick = async () => {
      if (stopped) return;
      try {
        const codes = await detector.detect(video);
        if (codes && codes.length) {
          const raw = (codes[0].rawValue || "").trim();
          const hit = inventory.find((p) => p.barcode && p.barcode === raw);
          if (hit && Date.now() - lastHit > 1200) {
            lastHit = Date.now();
            addToCart(hit.id);
            if (navigator.vibrate) navigator.vibrate(60);
            const hint = $("scanHint");
            if (hint) { hint.textContent = `Added ${hit.name}`; hint.classList.add("scan-ok"); setTimeout(() => hint.classList.remove("scan-ok"), 700); }
          } else if (!hit && raw && Date.now() - lastHit > 1200) {
            lastHit = Date.now();
            const hint = $("scanHint");
            if (hint) hint.textContent = `No product with barcode ${raw}`;
          }
        }
      } catch {}
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
  } catch (err) {
    stop();
    closeModal();
    toast("Couldn't access the camera — check permissions", "error");
  }
}

/* ---------- Cart ----------
   A cart line: { lid, id, qty, unit:"base"|"alt", price }.
   `price` is the effective unit price (may be overridden by the cashier).
   Stock is always tracked in base units; an "alt" unit consumes `size` base units. */
let cart = [];

const lineProduct = (c) => findProduct(c.id);
const lineSize = (c) => { const p = lineProduct(c); return (c.unit === "alt" && p?.altUnit) ? p.altUnit.size : 1; };
const lineDefaultPrice = (p, unit) => (unit === "alt" && p.altUnit ? p.altUnit.price : p.price);
const lineUnitName = (c) => { const p = lineProduct(c); return (c.unit === "alt" && p?.altUnit) ? p.altUnit.name : (p?.unit || "pc"); };
const lineBaseQty = (c) => c.qty * lineSize(c);
// Base units of a product already committed to the cart (optionally excluding one line).
const baseUsedFor = (id, exceptLid) =>
  cart.filter((c) => c.id === id && c.lid !== exceptLid).reduce((s, c) => s + lineBaseQty(c), 0);

// Drop any cart line whose product no longer exists (e.g. deleted from Inventory).
function pruneCart() {
  const before = cart.length;
  cart = cart.filter((c) => findProduct(c.id));
  return before !== cart.length;
}
const cartTotal = () => cart.reduce((s, c) => s + (Number(c.price) || 0) * c.qty, 0);

function addToCart(id, unit = "base") {
  const product = findProduct(id);
  if (!product || product.stock <= 0) return;
  if (unit === "alt" && !product.altUnit) unit = "base";
  const size = unit === "alt" && product.altUnit ? product.altUnit.size : 1;
  const used = baseUsedFor(id);
  if (used + size > product.stock) return toast("No more stock for " + product.name, "error");
  // Merge into an existing, un-overridden line of the same product+unit.
  const existing = cart.find((c) => c.id === id && c.unit === unit && c.price === lineDefaultPrice(product, unit));
  if (existing) existing.qty++;
  else cart.push({ lid: uid(), id, qty: 1, unit, price: lineDefaultPrice(product, unit) });
  renderCart();
}

function changeQty(lid, delta) {
  const item = cart.find((c) => c.lid === lid);
  if (!item) return;
  const p = findProduct(item.id);
  if (!p) { cart = cart.filter((c) => c.lid !== lid); return renderCart(); }
  const maxQty = Math.floor((p.stock - baseUsedFor(item.id, lid)) / lineSize(item));
  item.qty += delta;
  if (item.qty <= 0) cart = cart.filter((c) => c.lid !== lid);
  else if (item.qty > maxQty) { item.qty = maxQty; toast("Reached available stock", "error"); }
  renderCart();
}

// Set an absolute quantity (from the editable qty field).
function setQty(lid, value) {
  const item = cart.find((c) => c.lid === lid);
  if (!item) return;
  const p = findProduct(item.id);
  if (!p) { cart = cart.filter((c) => c.lid !== lid); return renderCart(); }
  let q = Math.floor(Number(value) || 0);
  const maxQty = Math.floor((p.stock - baseUsedFor(item.id, lid)) / lineSize(item));
  if (q <= 0) { cart = cart.filter((c) => c.lid !== lid); return renderCart(); }
  if (q > maxQty) { q = maxQty; toast("Reached available stock", "error"); }
  item.qty = q;
  renderCart();
}

function removeLine(lid) { cart = cart.filter((c) => c.lid !== lid); renderCart(); }

// #7 Line-item price override (manual price / per-item discount).
function editLinePrice(lid) {
  const item = cart.find((c) => c.lid === lid);
  if (!item) return;
  const p = findProduct(item.id);
  if (!p) return;
  const def = lineDefaultPrice(p, item.unit);
  openModal(`
    <div class="modal-head"><h3>Set Price — ${esc(p.name)}</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="field"><label>Unit price (₱) per ${esc(lineUnitName(item))}</label>
        <input class="input input-lg" id="linePrice" type="number" min="0" step="0.01" value="${item.price}" autofocus></div>
      <p class="hint-text">Regular price is ${peso(def)}. Lower it to give a discount, or raise it for a special price.</p>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="resetLinePrice('${lid}')">Reset to ${peso(def)}</button>
      <button class="btn btn-primary" onclick="saveLinePrice('${lid}')">Save</button>
    </div>`);
}
function saveLinePrice(lid) {
  const item = cart.find((c) => c.lid === lid);
  if (!item) return closeModal();
  const v = Number($("linePrice").value);
  if (!Number.isFinite(v) || v < 0) return toast("Enter a valid price", "error");
  item.price = round2(v);
  closeModal();
  renderCart();
}
function resetLinePrice(lid) {
  const item = cart.find((c) => c.lid === lid);
  if (item) { const p = findProduct(item.id); if (p) item.price = lineDefaultPrice(p, item.unit); }
  closeModal();
  renderCart();
}

function clearCart() { cart = []; renderCart(); }

function renderCart() {
  const box = $("cartItems");
  if (!box) return;
  pruneCart();
  if (cart.length === 0) {
    box.innerHTML = `<div class="cart-empty">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="9" cy="21" r="1"/><circle cx="20" cy="21" r="1"/><path d="M1 1h4l2.7 13.4a2 2 0 0 0 2 1.6h9.7a2 2 0 0 0 2-1.6L23 6H6"/></svg>
        <div>No items yet.<br>Tap a product to add it.</div></div>`;
  } else {
    box.innerHTML = cart
      .map((c) => {
        const p = findProduct(c.id);
        const unitName = lineUnitName(c);
        const def = lineDefaultPrice(p, c.unit);
        const overridden = Math.abs(c.price - def) > 0.001;
        return `<div class="cart-row">
            <div class="cart-row-info">
              <div class="cart-row-name">${esc(p.name)}${c.unit === "alt" ? ` <span class="unit-tag">${esc(unitName)}</span>` : ""}</div>
              <div class="cart-row-price">
                <button class="link-price ${overridden ? "is-edited" : ""}" onclick="editLinePrice('${c.lid}')" title="Set price">${peso(c.price)}${overridden ? " ✎" : ""}</button>
                × ${c.qty} = ${peso(c.price * c.qty)}
              </div>
            </div>
            <div class="qty">
              <button onclick="changeQty('${c.lid}', -1)" aria-label="Decrease">−</button>
              <input class="qty-input" type="number" min="0" value="${c.qty}" onchange="setQty('${c.lid}', this.value)" aria-label="Quantity">
              <button onclick="changeQty('${c.lid}', 1)" aria-label="Increase">+</button>
              <button class="qty-remove" onclick="removeLine('${c.lid}')" title="Remove" aria-label="Remove">✕</button>
            </div></div>`;
      })
      .join("");
  }
  const count = cart.reduce((s, c) => s + c.qty, 0);
  if ($("cartCount")) $("cartCount").textContent = count;
  if ($("cartTotal")) $("cartTotal").textContent = peso(cartTotal());
}

/* =====================================================
   CHECKOUT  (cash / gcash / utang, discounts, SC/PWD)
   ===================================================== */
const SC_PWD_RATE = 0.20; // Senior Citizen / PWD statutory discount

let payMode = "cash";
let saleGross = 0;            // cart subtotal for the open payment modal
let saleManualDiscount = 0;   // peso discount typed by the cashier
let saleSenior = false;       // Senior/PWD (20% + VAT exempt) applied?

const seniorDiscount = () => (saleSenior ? round2(saleGross * SC_PWD_RATE) : 0);
const totalDiscount = () => round2(Math.min(saleGross, saleManualDiscount + seniorDiscount()));
const netDue = () => Math.max(0, round2(saleGross - totalDiscount()));
function resetPayState() { saleGross = 0; saleManualDiscount = 0; saleSenior = false; payMode = "cash"; }

function checkout() {
  if (cart.length === 0) return toast("Cart is empty", "error");
  pruneCart();
  if (cart.length === 0) return toast("Cart is empty", "error");
  saleGross = cartTotal();
  saleManualDiscount = 0;
  saleSenior = false;
  payMode = "cash";
  const names = customers.map((c) => `<option value="${esc(c.name)}">`).join("");

  openModal(`
    <div class="modal-head"><h3>Payment</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="pay-total"><span>Total due</span><strong id="payDue">${peso(saleGross)}</strong></div>
      <div class="pay-breakdown hidden" id="payBreakdown"></div>

      <label class="check-row"><input type="checkbox" id="seniorChk" onchange="toggleSenior()"> Senior&nbsp;/&nbsp;PWD — 20% off, VAT-exempt</label>
      <div class="field hidden" id="seniorIdWrap"><label>SC / PWD ID number</label>
        <input class="input" id="seniorId" placeholder="ID shown on the card"></div>

      <div class="field"><label>Additional discount (₱)</label>
        <input class="input" id="discount" type="number" min="0" step="0.01" placeholder="0.00" oninput="applyDiscount()"></div>

      <div class="tabs">
        <button class="tab active" id="tab-cash" onclick="payTab('cash')">💵 Cash</button>
        <button class="tab" id="tab-gcash" onclick="payTab('gcash')">📱 GCash</button>
        <button class="tab" id="tab-utang" onclick="payTab('utang')">📒 Utang</button>
      </div>

      <div id="pane-cash">
        <div class="field"><label>Cash received</label>
          <input class="input input-lg" id="tendered" type="number" min="0" step="0.01" placeholder="0.00" oninput="updateChange()" autofocus></div>
        <div class="denoms">
          ${[20, 50, 100, 200, 500, 1000].map((d) => `<button class="denom" onclick="setTendered(${d})">${peso(d)}</button>`).join("")}
          <button class="denom" onclick="setTendered(netDue())">Exact</button>
        </div>
        <div class="change-display" id="changeDisplay"><span>Change</span><strong>₱0.00</strong></div>
      </div>

      <div id="pane-gcash" class="hidden">
        <div class="field"><label>GCash reference number (optional)</label>
          <input class="input" id="gcashRef" placeholder="e.g. 0023 1456 7890"></div>
        <p class="hint-text">Confirm the payment in your GCash app before completing the sale.</p>
      </div>

      <div id="pane-utang" class="hidden">
        <div class="field"><label>Customer name</label>
          <input class="input" id="utangName" list="custList" placeholder="e.g. Aling Nena">
          <datalist id="custList">${names}</datalist></div>
        <p class="hint-text">This sale will be added to the customer's outstanding balance.</p>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-success btn-lg" id="confirmPay" onclick="confirmPayment()">Confirm — ${peso(saleGross)}</button>
    </div>`);
}

function payTab(mode) {
  payMode = mode;
  ["cash", "gcash", "utang"].forEach((m) => {
    $("tab-" + m)?.classList.toggle("active", m === mode);
    $("pane-" + m)?.classList.toggle("hidden", m !== mode);
  });
}

function toggleSenior() {
  saleSenior = $("seniorChk").checked;
  $("seniorIdWrap")?.classList.toggle("hidden", !saleSenior);
  // A manual discount can't exceed what's left after the SC/PWD discount.
  applyDiscount();
}

function applyDiscount() {
  let d = Number($("discount").value) || 0;
  if (d < 0) d = 0;
  const maxManual = Math.max(0, round2(saleGross - seniorDiscount()));
  if (d > maxManual) { d = maxManual; $("discount").value = d.toFixed(2); }
  saleManualDiscount = round2(d);
  recompute();
}

function recompute() {
  const due = netDue();
  if ($("payDue")) $("payDue").textContent = peso(due);
  const bd = $("payBreakdown");
  if (bd) {
    const sd = seniorDiscount();
    let rows = "";
    if (sd > 0 || saleManualDiscount > 0) rows += `<div class="r-row"><span>Subtotal</span><span>${peso(saleGross)}</span></div>`;
    if (sd > 0) rows += `<div class="r-row"><span>Senior/PWD 20%</span><span>− ${peso(sd)}</span></div>`;
    if (saleManualDiscount > 0) rows += `<div class="r-row"><span>Discount</span><span>− ${peso(saleManualDiscount)}</span></div>`;
    bd.innerHTML = rows;
    bd.classList.toggle("hidden", rows === "");
  }
  if ($("confirmPay")) $("confirmPay").textContent = `Confirm — ${peso(due)}`;
  updateChange();
}

function setTendered(v) { $("tendered").value = v; updateChange(); }
function updateChange() {
  const disp = $("changeDisplay");
  if (!disp) return;
  const t = Number($("tendered").value) || 0;
  const change = t - netDue();
  disp.querySelector("strong").textContent = peso(Math.max(0, change));
  disp.classList.toggle("short", change < -0.0001);
}

function confirmPayment() {
  if (saleSenior && !($("seniorId")?.value || "").trim()) return toast("Enter the SC/PWD ID number", "error");
  const due = netDue();
  if (payMode === "cash") {
    const t = Number($("tendered").value) || 0;
    if (t < due - 0.0001) return toast("Cash received is less than the total", "error");
    finalizeSale("cash", { tendered: round2(t), change: round2(t - due) });
  } else if (payMode === "gcash") {
    finalizeSale("gcash", { reference: ($("gcashRef").value || "").trim() });
  } else {
    const name = ($("utangName").value || "").trim();
    if (!name) return toast("Enter a customer name", "error");
    // Enforce a credit limit if the existing customer has one set.
    const c = customers.find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (c && c.creditLimit > 0 && round2(c.balance + due) > c.creditLimit + 0.0001) {
      return toast(`Over credit limit — ${c.name} can owe up to ${peso(c.creditLimit)} (now ${peso(c.balance)})`, "error");
    }
    if (finalizeSale("utang", { customer: name })) addCredit(name, due);
  }
}

function finalizeSale(type, info) {
  pruneCart();
  if (cart.length === 0) { toast("Cart is empty", "error"); return false; }
  // Re-check stock (in base units) at the moment of sale in case it changed.
  const needed = {};
  for (const c of cart) {
    const p = findProduct(c.id);
    if (!p) { renderCart(); toast("A product in the cart is no longer available", "error"); return false; }
    needed[c.id] = (needed[c.id] || 0) + lineBaseQty(c);
  }
  for (const id in needed) {
    const p = findProduct(id);
    if (needed[id] > p.stock) { renderCart(); return toast(`Only ${p.stock} ${p.unit} of ${p.name} left in stock`, "error"), false; }
  }

  const items = cart.map((c) => {
    const p = findProduct(c.id);
    return { id: p.id, name: p.name, price: round2(c.price), cost: round2((p.cost || 0) * lineSize(c)), qty: c.qty, unit: lineUnitName(c), size: lineSize(c) };
  });
  const subtotal = round2(cartTotal());
  const discount = round2(Math.min(totalDiscount(), subtotal));
  const total = round2(subtotal - discount);
  const seniorId = saleSenior ? (($("seniorId")?.value || "").trim()) : "";

  for (const id in needed) { const p = findProduct(id); p.stock = Math.max(0, p.stock - needed[id]); }
  saveInventory();

  const sale = {
    id: uid(), date: new Date().toISOString(), items, subtotal, discount, total, type,
    senior: saleSenior, vatExempt: saleSenior, seniorId,
    cashier: currentSession()?.user || "",
    ...info,
  };
  sales.push(sale);
  saveSales();

  clearCart();
  resetPayState();
  renderProducts();
  closeModal();
  showReceipt(sale);
  const label = type === "utang" ? "Charged to " + info.customer : type === "gcash" ? "GCash sale — " + peso(total) : "Sale complete — " + peso(total);
  toast(label, "success");
  return true;
}

/* ---------- Hold / park sale ---------- */
let heldSales = JSON.parse(localStorage.getItem("heldSales") || "[]");
const saveHeld = () => safeSave("heldSales", heldSales);

function updateHeldBadge() {
  const b = $("heldBadge");
  if (!b) return;
  b.textContent = heldSales.length;
  b.style.display = heldSales.length ? "" : "none";
}

function holdCart() {
  pruneCart();
  if (cart.length === 0) return toast("Cart is empty", "error");
  const label = cart.map((c) => findProduct(c.id)?.name).filter(Boolean).slice(0, 2).join(", ");
  heldSales.push({ id: uid(), at: new Date().toISOString(), label, items: cart.map((c) => ({ id: c.id, qty: c.qty, unit: c.unit, price: c.price })) });
  saveHeld();
  cart = [];
  renderCart();
  updateHeldBadge();
  toast("Sale held", "success");
}

function openHeld() {
  if (heldSales.length === 0) return toast("No held sales", "");
  const rows = heldSales.slice().reverse().map((h) => {
    const total = h.items.reduce((s, it) => { const p = findProduct(it.id); return p ? s + (it.price != null ? it.price : p.price) * it.qty : s; }, 0);
    const count = h.items.reduce((s, it) => s + it.qty, 0);
    return `<div class="held-row">
      <div><strong>${esc(h.label || "Held sale")}</strong>
        <div class="muted-sm">${count} item${count === 1 ? "" : "s"} · ${peso(total)} · ${new Date(h.at).toLocaleTimeString("en-PH", { hour: "2-digit", minute: "2-digit" })}</div></div>
      <div class="t-actions">
        <button class="btn btn-primary" onclick="resumeHeld('${h.id}')">Resume</button>
        <button class="btn btn-danger btn-icon" onclick="deleteHeld('${h.id}')" title="Discard">✕</button>
      </div></div>`;
  }).join("");
  openModal(`
    <div class="modal-head"><h3>Held Sales</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">${rows}</div>
    <div class="modal-foot"><button class="btn btn-ghost" onclick="closeModal()">Close</button></div>`);
}

function resumeHeld(id) {
  const h = heldSales.find((x) => x.id === id);
  if (!h) return;
  if (cart.length > 0 && !confirm("Replace the current cart with this held sale?")) return;
  cart = h.items.filter((it) => findProduct(it.id)).map((it) => {
    const p = findProduct(it.id);
    const unit = it.unit === "alt" && p.altUnit ? "alt" : "base";
    return { lid: uid(), id: it.id, qty: it.qty, unit, price: it.price != null ? it.price : lineDefaultPrice(p, unit) };
  });
  heldSales = heldSales.filter((x) => x.id !== id);
  saveHeld();
  updateHeldBadge();
  closeModal();
  setView("sell");
  renderCart();
  toast("Sale resumed", "success");
}

function deleteHeld(id) {
  heldSales = heldSales.filter((x) => x.id !== id);
  saveHeld();
  updateHeldBadge();
  if (heldSales.length === 0) closeModal();
  else openHeld();
}

/* =====================================================
   RECEIPTS  (#5)
   ===================================================== */
const itemCount = (sale) => (sale.items || []).reduce((a, it) => a + it.qty, 0);
// Units of sale line `idx` already refunded. Refunds store the line index; legacy
// refunds without an index fall back to matching on the product name.
function refundedQty(sale, idx) {
  const name = (sale.items[idx] || {}).name;
  return (sale.refunds || []).reduce((s, r) => s + (r.items || []).reduce((a, it) =>
    a + ((it.idx != null ? it.idx === idx : it.name === name) ? it.qty : 0), 0), 0);
}
const refundedAmount = (sale) => round2((sale.refunds || []).reduce((s, r) => s + r.amount, 0));
// Recognized revenue: 0 if voided, otherwise total minus anything refunded.
const saleNetTotal = (sale) => (sale.voided ? 0 : round2(sale.total - refundedAmount(sale)));
const receiptFooter = () => (settings.receiptFooter || "Salamat po! 🙏");
// Store address / contact / TIN block for the receipt header (blank lines omitted).
function storeInfoText() {
  return [settings.storeAddress, settings.storeContact, settings.storeTin ? "TIN: " + settings.storeTin : ""]
    .map((s) => (s || "").trim()).filter(Boolean).map(esc).join("<br>");
}

// Shared subtotal / discount / TOTAL / VAT block, reused by the on-screen and print receipts.
function saleTotalsHTML(sale, rowClass, totalClass) {
  const subtotal = round2(sale.subtotal != null ? sale.subtotal : sale.total);
  const discount = round2(sale.discount || 0);
  const total = round2(sale.total);
  const refunded = refundedAmount(sale);
  const row = (a, b) => `<div class="${rowClass}"><span>${a}</span><span>${b}</span></div>`;
  let html = row("Items", itemCount(sale));
  if (discount > 0) { html += row("Subtotal", peso(subtotal)) + row(sale.senior ? "Discount (SC/PWD)" : "Discount", "− " + peso(discount)); }
  html += `<div class="${totalClass}"><span>TOTAL</span><span>${peso(total)}</span></div>`;
  if (sale.vatExempt) html += row("VAT", "Exempt");
  else if (VAT_RATE > 0) html += row(`VAT (${Math.round(VAT_RATE * 100)}% incl.)`, peso(round2(total - total / (1 + VAT_RATE))));
  if (refunded > 0) html += row("Refunded", "− " + peso(refunded)) + row("Net", peso(round2(total - refunded)));
  return html;
}

// Payment-method lines for a receipt, in the given row class.
function payLines(sale, rowClass) {
  const row = (a, b) => `<div class="${rowClass}"><span>${a}</span><span>${b}</span></div>`;
  let h;
  if (sale.type === "utang") h = row("Charged to Utang", esc(sale.customer));
  else if (sale.type === "gcash") h = row("GCash" + (sale.reference ? " #" + esc(sale.reference) : ""), peso(sale.total));
  else h = row("Cash", peso(sale.tendered)) + row("Change", peso(sale.change));
  if (sale.seniorId) h += row("SC/PWD ID", esc(sale.seniorId));
  return h;
}

const itemLabel = (it) => esc(it.name) + (it.unit && it.unit !== "pc" && it.size > 1 ? ` (${esc(it.unit)})` : "");
function receiptLines(sale) {
  return sale.items
    .map((it) => `<div class="r-row"><span>${itemLabel(it)} ×${it.qty}</span><span>${peso(it.price * it.qty)}</span></div>`)
    .join("");
}

function showReceipt(sale) {
  const d = new Date(sale.date);
  const mark = sale.voided ? `<div class="r-void">★ VOIDED ★</div>`
    : refundedAmount(sale) > 0 ? `<div class="r-void">★ PARTIAL REFUND ★</div>` : "";

  openModal(`
    <div class="modal-head"><h3>Receipt</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="receipt">
        <div class="r-store">${esc(storeName())}</div>
        ${storeInfoText() ? `<div class="r-meta">${storeInfoText()}</div>` : ""}
        <div class="r-meta">${d.toLocaleString("en-PH")}<br>Receipt #${sale.id.slice(-6).toUpperCase()}${sale.cashier ? "<br>Cashier: " + esc(sale.cashier) : ""}</div>
        ${mark}
        <div class="r-divider"></div>
        ${receiptLines(sale)}
        <div class="r-divider"></div>
        ${saleTotalsHTML(sale, "r-row", "r-row r-total")}
        ${payLines(sale, "r-row")}
        <div class="r-thanks">${esc(receiptFooter())}</div>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Close</button>
      <button class="btn btn-primary" onclick="printReceipt('${sale.id}')">🖨️ Print</button>
    </div>`);
}

function printReceipt(saleId) {
  const sale = sales.find((s) => s.id === saleId);
  if (!sale) return;
  const d = new Date(sale.date);
  const w = window.open("", "_blank", "width=320,height=600");
  if (!w) return toast("Allow pop-ups to print receipts", "error");
  const mark = sale.voided ? "*** VOIDED ***" : refundedAmount(sale) > 0 ? "*** PARTIAL REFUND ***" : "";
  w.document.write(`<html><head><title>Receipt</title><style>
    body{font-family:'Courier New',monospace;font-size:12px;padding:12px;color:#000}
    .c{text-align:center}.b{font-weight:bold}.row{display:flex;justify-content:space-between;margin:3px 0}
    hr{border:none;border-top:1px dashed #000;margin:8px 0}.big{font-size:15px}.void{text-align:center;font-weight:bold;margin:6px 0}
    </style></head><body>
    <div class="c b big">${esc(storeName())}</div>
    ${storeInfoText() ? `<div class="c">${storeInfoText()}</div>` : ""}
    <div class="c">${d.toLocaleString("en-PH")}<br>Receipt #${sale.id.slice(-6).toUpperCase()}${sale.cashier ? "<br>Cashier: " + esc(sale.cashier) : ""}</div>
    ${mark ? `<div class="void">${mark}</div>` : ""}<hr>
    ${sale.items.map((it) => `<div class="row"><span>${itemLabel(it)} x${it.qty}</span><span>${peso(it.price * it.qty)}</span></div>`).join("")}
    <hr>${saleTotalsHTML(sale, "row", "row b big")}
    ${payLines(sale, "row")}
    <hr><div class="c">${esc(receiptFooter())}</div>
    <script>window.onload=function(){window.print();}<\/script>
    </body></html>`);
  w.document.close();
}

/* ---------- Sales history: filtering, paging, void, export ---------- */
let salesRange = "all";       // all | today | 7 | 30
let salesShown = SALES_PAGE;  // how many rows are currently revealed

let salesQuery = "";          // #5 free-text search over receipt / customer / item

function filteredSales() {
  let list = sales;
  if (salesRange === "today") list = list.filter((s) => isToday(s.date));
  else if (salesRange !== "all") {
    const days = Number(salesRange), now = Date.now();
    list = list.filter((s) => now - new Date(s.date).getTime() <= days * 864e5);
  }
  const q = salesQuery.trim().toLowerCase();
  if (q) {
    list = list.filter((s) =>
      ("#" + s.id.slice(-6)).toLowerCase().includes(q) ||
      (s.customer || "").toLowerCase().includes(q) ||
      (s.cashier || "").toLowerCase().includes(q) ||
      (s.reference || "").toLowerCase().includes(q) ||
      (s.items || []).some((it) => (it.name || "").toLowerCase().includes(q)));
  }
  return list;
}
function setSalesQuery(v) { salesQuery = v || ""; salesShown = SALES_PAGE; renderSales(); }

function renderSalesFilterChips() {
  const wrap = $("salesFilterChips");
  if (!wrap) return;
  const opts = [["all", "All"], ["today", "Today"], ["7", "Last 7 days"], ["30", "Last 30 days"]];
  wrap.innerHTML = opts.map(([v, l]) => `<button class="chip ${v === salesRange ? "active" : ""}" data-range="${v}">${l}</button>`).join("");
}
function setSalesRange(v) { salesRange = v; salesShown = SALES_PAGE; renderSalesFilterChips(); renderSales(); }

function renderSales() {
  renderSalesFilterChips();
  const table = $("salesTable");
  if (!table) return;
  const list = filteredSales().slice().reverse();
  if (list.length === 0) {
    table.innerHTML = `<tr><td colspan="5"><div class="empty-state">No sales in this range.</div></td></tr>`;
    return;
  }
  const page = list.slice(0, salesShown);
  table.innerHTML = page
    .map((s) => {
      const d = new Date(s.date);
      const count = itemCount(s);
      const typeBadge = s.type === "utang" ? `<span class="badge badge-low">Utang</span>`
        : s.type === "gcash" ? `<span class="badge badge-ok">GCash</span>` : `<span class="badge badge-ok">Cash</span>`;
      const statusBadge = s.voided ? `<span class="badge badge-out">Void</span>`
        : refundedAmount(s) > 0 ? `<span class="badge badge-low">Refunded</span>` : "";
      const netNote = (!s.voided && refundedAmount(s) > 0) ? `<div class="muted-sm">Net ${peso(saleNetTotal(s))}</div>` : "";
      return `<tr class="${s.voided ? "row-void" : ""}">
        <td>${d.toLocaleDateString("en-PH")}<div class="muted-sm">${d.toLocaleTimeString("en-PH", { hour: "2-digit", minute: "2-digit" })}${s.cashier ? " · " + esc(s.cashier) : ""}</div></td>
        <td>#${s.id.slice(-6).toUpperCase()}</td>
        <td>${count} item${count === 1 ? "" : "s"}</td>
        <td class="t-name">${peso(s.total)} ${typeBadge} ${statusBadge}${netNote}</td>
        <td><div class="t-actions">
          <button class="btn btn-ghost" data-sale="${s.id}" data-act="view">View</button>
          ${s.voided ? "" : `<button class="btn btn-ghost" data-sale="${s.id}" data-act="refund">Refund</button>
          <button class="btn btn-danger" data-sale="${s.id}" data-act="void">Void</button>`}
        </div></td>
      </tr>`;
    })
    .join("");
  if (list.length > salesShown) {
    table.innerHTML += `<tr><td colspan="5" style="text-align:center">
      <button class="btn btn-ghost" data-act="more">Show more (${list.length - salesShown} remaining)</button></td></tr>`;
  }
}

function voidSale(id) {
  const sale = sales.find((s) => s.id === id);
  if (!sale || sale.voided) return;
  openModal(`
    <div class="modal-head"><h3>Void Sale</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <p>Void receipt <strong>#${sale.id.slice(-6).toUpperCase()}</strong> for <strong>${peso(sale.total)}</strong>?</p>
      <p class="hint-text">Stock will be returned${sale.type === "utang" ? " and the customer's utang reduced" : ""}. The sale stays on record marked as voided.</p>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-danger" onclick="confirmVoid('${sale.id}')">Void Sale</button>
    </div>`);
}

function confirmVoid(id) {
  const sale = sales.find((s) => s.id === id);
  if (!sale || sale.voided) return;
  // Return stock by stable product ID (falling back to name), in base units.
  (sale.items || []).forEach((it) => {
    const p = productForItem(it);
    if (p) p.stock += it.qty * (it.size || 1);
  });
  saveInventory();
  // Reverse the credit if this was an utang sale.
  if (sale.type === "utang") {
    const c = customers.find((x) => x.name.toLowerCase() === (sale.customer || "").toLowerCase());
    if (c) {
      c.balance = Math.max(0, round2(c.balance - sale.total));
      c.history.push({ type: "void", amount: sale.total, date: new Date().toISOString() });
      saveCustomers();
    }
  }
  sale.voided = true;
  sale.voidedAt = new Date().toISOString();
  saveSales();
  closeModal();
  renderSales();
  toast("Sale voided — stock returned", "success");
}

/* ---------- Returns / partial refund ---------- */
function refundSale(id) {
  const sale = sales.find((s) => s.id === id);
  if (!sale || sale.voided) return;
  const rows = sale.items
    .map((it, i) => ({ it, i, remaining: it.qty - refundedQty(sale, i) }))
    .filter((r) => r.remaining > 0);
  if (rows.length === 0) return toast("Everything has been refunded already", "");
  const body = rows.map((r) => `<div class="refund-row">
      <div><strong>${itemLabel(r.it)}</strong><div class="muted-sm">${peso(r.it.price)} · ${r.remaining} refundable</div></div>
      <input class="input" id="rf-${r.i}" type="number" min="0" max="${r.remaining}" value="0" style="width:84px">
    </div>`).join("");
  openModal(`
    <div class="modal-head"><h3>Refund Items</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">${body}<p class="hint-text">Enter the quantity to return for each item. Stock is restored and revenue reduced.</p></div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-danger" onclick="confirmRefund('${sale.id}')">Refund</button>
    </div>`);
}

function confirmRefund(id) {
  const sale = sales.find((s) => s.id === id);
  if (!sale || sale.voided) return;
  const items = [];
  sale.items.forEach((it, i) => {
    const el = $("rf-" + i);
    if (!el) return;
    let q = Math.floor(Number(el.value) || 0);
    const remaining = it.qty - refundedQty(sale, i);
    if (q > remaining) q = remaining;
    if (q > 0) items.push({ idx: i, id: it.id, name: it.name, price: it.price, cost: it.cost || 0, qty: q, unit: it.unit, size: it.size || 1 });
  });
  if (items.length === 0) return toast("Enter a quantity to refund", "error");
  const amount = round2(items.reduce((s, it) => s + it.price * it.qty, 0));
  items.forEach((it) => { const p = productForItem(it); if (p) p.stock += it.qty * (it.size || 1); });
  saveInventory();
  if (sale.type === "utang") {
    const c = customers.find((x) => x.name.toLowerCase() === (sale.customer || "").toLowerCase());
    if (c) { c.balance = Math.max(0, round2(c.balance - amount)); c.history.push({ type: "refund", amount, date: new Date().toISOString() }); saveCustomers(); }
  }
  sale.refunds = sale.refunds || [];
  sale.refunds.push({ date: new Date().toISOString(), items, amount, cashier: currentSession()?.user || "" });
  saveSales();
  closeModal();
  renderSales();
  toast("Refunded " + peso(amount), "success");
}

const csvCell = (v) => { const s = String(v == null ? "" : v); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
function exportSalesCSV() {
  const list = filteredSales();
  if (list.length === 0) return toast("No sales to export", "error");
  const header = ["Date", "Time", "Receipt", "Cashier", "Type", "Items", "Subtotal", "Discount", "Total", "Refunded", "Net", "Customer", "Reference", "Tendered", "Change", "Status"];
  const rows = list.map((s) => {
    const d = new Date(s.date);
    return [
      d.toLocaleDateString("en-PH"), d.toLocaleTimeString("en-PH"),
      "#" + s.id.slice(-6).toUpperCase(), s.cashier || "", s.type, itemCount(s),
      s.subtotal != null ? s.subtotal : s.total, s.discount || 0, s.total,
      refundedAmount(s), saleNetTotal(s),
      s.customer || "", s.reference || "", s.tendered != null ? s.tendered : "", s.change != null ? s.change : "",
      s.voided ? "VOID" : refundedAmount(s) > 0 ? "REFUNDED" : "OK",
    ];
  });
  const csv = [header, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n");
  const blob = new Blob(["﻿" + csv], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "sari2-sales-" + new Date().toISOString().slice(0, 10) + ".csv";
  a.click();
  URL.revokeObjectURL(a.href);
  toast("Sales exported", "success");
}

/* =====================================================
   UTANG / CREDIT  (#8)
   ===================================================== */
function addCredit(name, amount) {
  let c = customers.find((x) => x.name.toLowerCase() === name.toLowerCase());
  if (!c) { c = { id: uid(), name, balance: 0, history: [], phone: "", dueDate: "", creditLimit: 0 }; customers.push(c); }
  c.balance = round2(c.balance + amount);
  c.history.push({ type: "charge", amount: round2(amount), date: new Date().toISOString() });
  saveCustomers();
}

const isOverdue = (c) => !!(c.dueDate && c.balance > 0.001 && new Date(c.dueDate + "T23:59:59") < new Date());

// #8 Edit a customer's phone, credit limit and payment due date.
function editCustomer(id) {
  const c = customers.find((x) => x.id === id);
  if (!c) return;
  openModal(`
    <div class="modal-head"><h3>${esc(c.name)}</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="field" style="margin-bottom:12px"><label>Phone number</label><input class="input" id="custPhone" value="${esc(c.phone || "")}" placeholder="09xx xxx xxxx"></div>
      <div class="grid-2">
        <div class="field"><label>Credit limit (₱, 0 = none)</label><input class="input" id="custLimit" type="number" min="0" step="0.01" value="${c.creditLimit || 0}"></div>
        <div class="field"><label>Payment due date</label><input class="input" id="custDue" type="date" value="${esc(c.dueDate || "")}"></div>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-primary" onclick="saveCustomer('${c.id}')">Save</button>
    </div>`);
}
function saveCustomer(id) {
  const c = customers.find((x) => x.id === id);
  if (!c) return closeModal();
  c.phone = ($("custPhone").value || "").trim();
  c.creditLimit = Math.max(0, Number($("custLimit").value) || 0);
  c.dueDate = $("custDue").value || "";
  saveCustomers();
  closeModal();
  renderUtang();
  toast("Customer updated", "success");
}

function payUtang(id) {
  const c = customers.find((x) => x.id === id);
  if (!c) return;
  openModal(`
    <div class="modal-head"><h3>Receive Payment</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="pay-total"><span>${esc(c.name)} owes</span><strong>${peso(c.balance)}</strong></div>
      <div class="field"><label>Payment amount</label>
        <input class="input input-lg" id="payAmt" type="number" min="0" step="0.01" value="${c.balance.toFixed(2)}" autofocus></div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-success" onclick="confirmUtangPay('${c.id}')">Record Payment</button>
    </div>`);
}

function confirmUtangPay(id) {
  const c = customers.find((x) => x.id === id);
  if (!c) return;
  const amt = Number($("payAmt").value) || 0;
  if (amt <= 0) return toast("Enter an amount", "error");
  if (amt > c.balance + 0.0001) return toast("Payment is more than the balance", "error");
  c.balance = Math.max(0, round2(c.balance - amt));
  c.history.push({ type: "payment", amount: round2(amt), date: new Date().toISOString() });
  saveCustomers();
  closeModal();
  renderUtang();
  toast("Payment recorded — " + peso(amt), "success");
}

function renderUtang() {
  const table = $("utangTable");
  if (!table) return;
  const debtors = customers.filter((c) => c.balance > 0.001);
  const totalOut = debtors.reduce((s, c) => s + c.balance, 0);
  if ($("utangTotal")) $("utangTotal").textContent = peso(totalOut);

  if (debtors.length === 0) {
    table.innerHTML = `<tr><td colspan="3"><div class="empty-state">No outstanding utang. 🎉</div></td></tr>`;
    return;
  }
  table.innerHTML = debtors
    .sort((a, b) => (isOverdue(b) - isOverdue(a)) || (b.balance - a.balance))
    .map((c) => {
      const last = (c.history || [])[c.history.length - 1];
      const lastTxt = last ? "Last: " + new Date(last.date).toLocaleDateString("en-PH") : "";
      const limitTxt = c.creditLimit > 0 ? ` · limit ${peso(c.creditLimit)}` : "";
      const dueTxt = c.dueDate ? `<span class="badge ${isOverdue(c) ? "badge-out" : "badge-low"}">${isOverdue(c) ? "Overdue" : "Due"} ${new Date(c.dueDate + "T00:00:00").toLocaleDateString("en-PH")}</span>` : "";
      const phoneTxt = c.phone ? `<a class="muted-sm phone-link" href="tel:${esc(c.phone)}">${esc(c.phone)}</a>` : "";
      return `<tr>
        <td class="t-name">${esc(c.name)}<div class="muted-sm">${phoneTxt}${phoneTxt && limitTxt ? "" : ""}</div></td>
        <td><span class="badge badge-out">${peso(c.balance)}</span> ${dueTxt}<div class="muted-sm">${lastTxt}${limitTxt}</div></td>
        <td><div class="t-actions">
          <button class="btn btn-ghost" onclick="customerHistory('${c.id}')">History</button>
          <button class="btn btn-ghost btn-icon" onclick="editCustomer('${c.id}')" title="Edit customer">⚙</button>
          <button class="btn btn-success" onclick="payUtang('${c.id}')">Receive Payment</button>
        </div></td>
      </tr>`;
    })
    .join("");
}

function customerHistory(id) {
  const c = customers.find((x) => x.id === id);
  if (!c) return;
  const meta = { charge: ["Charge", "+"], payment: ["Payment", "−"], void: ["Voided sale", "−"] };
  const rows = (c.history || []).slice().reverse()
    .map((h) => {
      const [label, sign] = meta[h.type] || [h.type, ""];
      return `<div class="r-row"><span>${new Date(h.date).toLocaleString("en-PH")}<br><span class="muted-sm">${label}</span></span><span>${sign} ${peso(h.amount)}</span></div>`;
    })
    .join("") || `<p class="hint-text">No history yet.</p>`;
  openModal(`
    <div class="modal-head"><h3>${esc(c.name)}</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="pay-total"><span>Current balance</span><strong>${peso(c.balance)}</strong></div>
      <div class="receipt" style="font-family:inherit">${rows}</div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Close</button>
      ${c.balance > 0.001 ? `<button class="btn btn-success" onclick="payUtang('${c.id}')">Receive Payment</button>` : ""}
    </div>`);
}

/* =====================================================
   INVENTORY  (#2 edit)
   ===================================================== */
// Build an altUnit object from a set of input ids, or null if no name is given.
function readAltUnit(nameId, sizeId, priceId) {
  const an = ($(nameId)?.value || "").trim();
  if (!an) return null;
  return { name: an, size: Math.max(1, Math.floor(Number($(sizeId)?.value) || 1)), price: Number($(priceId)?.value) || 0 };
}

function addItem() {
  const name = $("itemName").value.trim();
  const price = $("itemPrice").value;
  const cost = $("itemCost") ? $("itemCost").value : "";
  const stock = $("itemStock").value;
  const category = $("itemCategory").value.trim() || "Other";
  const barcode = $("itemBarcode").value.trim();
  const supplier = $("itemSupplier") ? $("itemSupplier").value.trim() : "";
  const unit = ($("itemUnit")?.value || "").trim() || "pc";
  const altUnit = readAltUnit("itemAltName", "itemAltSize", "itemAltPrice");

  if (!name || price === "" || stock === "") return toast("Please fill name, price and stock", "error");
  const priceN = Number(price), costN = Number(cost) || 0, stockN = Number(stock);
  if (!Number.isFinite(priceN) || !Number.isFinite(stockN)) return toast("Price and stock must be numbers", "error");
  if (priceN < 0 || costN < 0 || stockN < 0) return toast("Price, cost and stock cannot be negative", "error");
  if (inventory.some((p) => barcode && p.barcode === barcode)) return toast("Another product already uses that barcode", "error");

  inventory.push({ id: uid(), name, price: priceN, cost: costN, stock: stockN, category, barcode, supplier, unit, altUnit, icon: iconFor(category) });
  saveInventory();
  ["itemName", "itemPrice", "itemCost", "itemStock", "itemCategory", "itemBarcode", "itemSupplier", "itemUnit", "itemAltName", "itemAltSize", "itemAltPrice"].forEach((id) => { if ($(id)) $(id).value = ""; });
  displayInventory();
  toast("Added " + name, "success");
}

function editItem(id) {
  const p = findProduct(id);
  if (!p) return;
  openModal(`
    <div class="modal-head"><h3>Edit Product</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="field"><label>Product name</label><input class="input" id="edName" value="${esc(p.name)}"></div>
      <div class="grid-2">
        <div class="field"><label>Price (₱)</label><input class="input" id="edPrice" type="number" min="0" step="0.01" value="${p.price}"></div>
        <div class="field"><label>Cost (₱)</label><input class="input" id="edCost" type="number" min="0" step="0.01" value="${p.cost || 0}"></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>Stock</label><input class="input" id="edStock" type="number" min="0" value="${p.stock}"></div>
        <div class="field"><label>Category</label><input class="input" id="edCat" value="${esc(p.category)}"></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>Barcode</label><input class="input" id="edBarcode" value="${esc(p.barcode || "")}"></div>
        <div class="field"><label>Supplier</label><input class="input" id="edSupplier" value="${esc(p.supplier || "")}"></div>
      </div>
      <div class="field"><label>Base unit (how stock is counted)</label><input class="input" id="edUnit" value="${esc(p.unit || "pc")}" placeholder="pc"></div>
      <div class="alt-unit-box">
        <div class="muted-sm" style="margin-bottom:8px">Optional bigger unit — e.g. sell a "Pack" of several pieces at once.</div>
        <div class="grid-3">
          <div class="field"><label>Unit name</label><input class="input" id="edAltName" value="${esc(p.altUnit?.name || "")}" placeholder="Pack"></div>
          <div class="field"><label>= how many ${esc(p.unit || "pc")}</label><input class="input" id="edAltSize" type="number" min="1" step="1" value="${p.altUnit?.size || ""}" placeholder="12"></div>
          <div class="field"><label>Unit price (₱)</label><input class="input" id="edAltPrice" type="number" min="0" step="0.01" value="${p.altUnit?.price ?? ""}" placeholder="0.00"></div>
        </div>
      </div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-primary" onclick="saveEdit('${id}')">Save Changes</button>
    </div>`);
}

function saveEdit(id) {
  const p = findProduct(id);
  if (!p) return toast("Product no longer exists", "error");
  const name = $("edName").value.trim();
  if (!name) return toast("Name is required", "error");
  const price = Number($("edPrice").value) || 0;
  const cost = Number($("edCost").value) || 0;
  const stock = Number($("edStock").value) || 0;
  if (price < 0 || cost < 0 || stock < 0) return toast("Price, cost and stock cannot be negative", "error");
  const barcode = $("edBarcode").value.trim();
  if (inventory.some((x) => x.id !== id && barcode && x.barcode === barcode)) return toast("Another product already uses that barcode", "error");
  p.name = name;
  p.price = price;
  p.cost = cost;
  p.stock = stock;
  p.category = $("edCat").value.trim() || "Other";
  p.barcode = barcode;
  p.supplier = $("edSupplier").value.trim();
  p.unit = ($("edUnit").value || "").trim() || "pc";
  p.altUnit = readAltUnit("edAltName", "edAltSize", "edAltPrice");
  p.icon = iconFor(p.category);
  saveInventory();
  closeModal();
  displayInventory();
  toast("Updated " + name, "success");
}

function deleteItem(id) {
  const p = findProduct(id);
  if (!p) return;
  openModal(`
    <div class="modal-head"><h3>Delete Product</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body"><p>Delete <strong>${esc(p.name)}</strong>? This cannot be undone.</p></div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn-danger" onclick="confirmDelete('${id}')">Delete</button>
    </div>`);
}
function confirmDelete(id) {
  const name = findProduct(id)?.name;
  inventory = inventory.filter((p) => p.id !== id);
  saveInventory();
  closeModal();
  displayInventory();
  renderCart(); // a deleted product may be sitting in the open cart
  toast("Removed " + name);
}

const marginPct = (p) => (p.price > 0 ? Math.round(((p.price - (p.cost || 0)) / p.price) * 100) : 0);

function displayInventory() {
  const table = $("inventoryTable");
  if (!table) return;
  if (inventory.length === 0) {
    table.innerHTML = `<tr><td colspan="8"><div class="empty-state">No products yet. Add your first product above.</div></td></tr>`;
    return;
  }
  const q = ($("inventorySearch")?.value || "").toLowerCase().trim();
  const list = inventory.filter((p) =>
    !q || p.name.toLowerCase().includes(q) || (p.category || "").toLowerCase().includes(q) || (p.barcode || "").includes(q));
  if (list.length === 0) {
    table.innerHTML = `<tr><td colspan="8"><div class="empty-state">No products match "${esc(q)}".</div></td></tr>`;
    return;
  }
  table.innerHTML = list
    .map((item) => {
      const st = stockStatus(item.stock);
      const m = marginPct(item);
      const altLine = item.altUnit ? `<div class="muted-sm">${esc(item.altUnit.name)} (${item.altUnit.size}): ${peso(item.altUnit.price)}</div>` : "";
      return `<tr>
          <td class="t-name">${item.icon} ${esc(item.name)}</td>
          <td><span class="muted-sm">${esc(item.category)}</span></td>
          <td>${peso(item.price)}${altLine}</td>
          <td>${peso(item.cost || 0)}</td>
          <td><span class="muted-sm">${m}%</span></td>
          <td>${item.stock} <span class="muted-sm">${esc(item.unit || "pc")}</span></td>
          <td><span class="badge ${st.cls}">${st.label}</span></td>
          <td><div class="t-actions">
            <button class="btn btn-ghost btn-icon" onclick="editItem('${item.id}')" title="Edit">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:16px;height:16px"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
            </button>
            <button class="btn btn-danger btn-icon" onclick="deleteItem('${item.id}')" title="Delete">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width:16px;height:16px"><path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
            </button>
          </div></td>
        </tr>`;
    })
    .join("");
}

/* ---------- Restock ---------- */
function renderStocks() {
  const table = $("stocksTable");
  if (!table) return;
  if (inventory.length === 0) {
    table.innerHTML = `<tr><td colspan="4"><div class="empty-state">No products to restock.</div></td></tr>`;
    return;
  }
  table.innerHTML = inventory
    .map((item) => {
      const st = stockStatus(item.stock);
      return `<tr>
          <td class="t-name">${item.icon} ${esc(item.name)}</td>
          <td>${item.stock}</td>
          <td><span class="badge ${st.cls}">${st.label}</span></td>
          <td><div class="qty">
            <input class="input" id="restock-${item.id}" type="number" min="1" placeholder="Qty" style="width:90px;padding:8px 10px">
            <button class="btn btn-primary" onclick="restock('${item.id}')">Add</button>
          </div></td>
        </tr>`;
    })
    .join("");
}
function restock(id) {
  const p = findProduct(id);
  const amount = Number($("restock-" + id).value);
  if (!amount || amount <= 0) return toast("Enter a quantity", "error");
  p.stock += amount;
  saveInventory();
  renderStocks();
  toast("Restocked " + p.name + " (+" + amount + ")", "success");
}

/* =====================================================
   DASHBOARD
   ===================================================== */
const isToday = (iso) => new Date(iso).toDateString() === new Date().toDateString();

// Profit for one sale = Σ (price − cost) × qty − discount, less the margin on any refunded items.
function saleProfit(sale) {
  if (sale.voided) return 0;
  const gross = (sale.items || []).reduce((s, it) => s + ((it.price || 0) - (it.cost || 0)) * it.qty, 0) - (sale.discount || 0);
  const refundLost = (sale.refunds || []).reduce((s, r) => s + r.items.reduce((a, it) => a + ((it.price || 0) - (it.cost || 0)) * it.qty, 0), 0);
  return round2(gross - refundLost);
}
const stockValuation = () => round2(inventory.reduce((s, p) => s + (p.cost || 0) * p.stock, 0));

let dashRange = "today";   // #13 today | 7 | 30 | all
const DASH_LABELS = { today: "Today", "7": "Last 7 days", "30": "Last 30 days", all: "All time" };
function inDashRange(iso) {
  if (dashRange === "today") return isToday(iso);
  if (dashRange === "all") return true;
  return Date.now() - new Date(iso).getTime() <= Number(dashRange) * 864e5;
}
function setDashRange(v) { dashRange = v || "today"; renderDashboard(); }
function renderDashRangeChips() {
  const wrap = $("dashRangeChips");
  if (!wrap) return;
  wrap.innerHTML = Object.entries(DASH_LABELS)
    .map(([v, l]) => `<button class="chip ${v === dashRange ? "active" : ""}" data-dash="${v}">${l}</button>`).join("");
}

function renderDashboard() {
  renderDashRangeChips();
  const period = sales.filter((s) => inDashRange(s.date) && !s.voided);
  const salesTotal = period.reduce((s, x) => s + saleNetTotal(x), 0);
  const profitTotal = period.reduce((s, x) => s + saleProfit(x), 0);
  const outstanding = customers.reduce((s, c) => s + Math.max(0, c.balance), 0);
  const lbl = DASH_LABELS[dashRange] || "Today";
  document.querySelectorAll(".stat-period").forEach((el) => (el.textContent = lbl));

  if ($("statSales")) $("statSales").textContent = peso(salesTotal);
  if ($("statProfit")) $("statProfit").textContent = peso(profitTotal);
  if ($("statOrders")) $("statOrders").textContent = period.length;
  if ($("statProducts")) $("statProducts").textContent = inventory.length;
  if ($("statValue")) $("statValue").textContent = peso(stockValuation());
  const lowItems = inventory.filter((p) => p.stock <= LOW_STOCK);
  if ($("statLow")) $("statLow").textContent = lowItems.length;
  if ($("statUtang")) $("statUtang").textContent = peso(outstanding);

  const table = $("lowStockTable");
  if (table) {
    if (lowItems.length === 0) {
      table.innerHTML = `<tr><td colspan="4"><div class="empty-state">Everything is well stocked. 🎉</div></td></tr>`;
    } else {
      table.innerHTML = lowItems
        .map((item) => {
          const st = stockStatus(item.stock);
          return `<tr><td class="t-name">${item.icon} ${esc(item.name)}</td><td>${peso(item.price)}</td><td>${item.stock}</td><td><span class="badge ${st.cls}">${st.label}</span></td></tr>`;
        })
        .join("");
    }
  }
}

/* =====================================================
   Z-READING  (end-of-day cash reconciliation)
   ===================================================== */
let zData = null;
function zReading() {
  const day = sales.filter((s) => isToday(s.date) && !s.voided);
  const agg = { count: day.length, gross: 0, net: 0, discount: 0, refunds: 0, cash: 0, gcash: 0, utang: 0, cashRefund: 0, byCashier: {} };
  day.forEach((s) => {
    agg.gross += s.total;
    agg.net += saleNetTotal(s);
    agg.discount += s.discount || 0;
    agg.refunds += refundedAmount(s);
    if (s.type === "cash") agg.cash += s.total;
    else if (s.type === "gcash") agg.gcash += s.total;
    else if (s.type === "utang") agg.utang += s.total;
    if (s.type === "cash") agg.cashRefund += refundedAmount(s);
    // Per-cashier shift breakdown.
    const who = s.cashier || "—";
    const cb = (agg.byCashier[who] = agg.byCashier[who] || { count: 0, net: 0, cash: 0 });
    cb.count++; cb.net += saleNetTotal(s);
    if (s.type === "cash") cb.cash += s.total - refundedAmount(s);
  });
  zData = agg;
  openModal(`
    <div class="modal-head"><h3>Z-Reading — ${new Date().toLocaleDateString("en-PH")}</h3><button class="modal-close" onclick="closeModal()">×</button></div>
    <div class="modal-body">
      <div class="grid-2">
        <div class="field"><label>Opening cash (float)</label><input class="input" id="zOpening" type="number" min="0" step="0.01" value="0" oninput="zRecompute()" autofocus></div>
        <div class="field"><label>Counted cash</label><input class="input" id="zCounted" type="number" min="0" step="0.01" placeholder="optional" oninput="zRecompute()"></div>
      </div>
      <div class="receipt" style="font-family:inherit" id="zReport"></div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" onclick="closeModal()">Close</button>
      <button class="btn btn-primary" onclick="printZReading()">🖨️ Print</button>
    </div>`);
  zRecompute();
}

function zRecompute() {
  if (!zData) return;
  const opening = Number($("zOpening").value) || 0;
  const counted = $("zCounted").value === "" ? null : Number($("zCounted").value);
  const expected = round2(opening + zData.cash - zData.cashRefund);
  const variance = counted == null ? null : round2(counted - expected);
  const row = (a, b) => `<div class="r-row"><span>${a}</span><span>${b}</span></div>`;
  $("zReport").innerHTML =
    row("Orders", zData.count) +
    row("Gross sales", peso(zData.gross)) +
    row("Discounts", "− " + peso(zData.discount)) +
    row("Refunds", "− " + peso(zData.refunds)) +
    `<div class="r-row r-total"><span>NET SALES</span><span>${peso(zData.net)}</span></div>` +
    `<div class="r-divider"></div>` +
    row("Cash", peso(zData.cash)) + row("GCash", peso(zData.gcash)) + row("Utang (credit)", peso(zData.utang)) +
    (Object.keys(zData.byCashier).length > 1
      ? `<div class="r-divider"></div>` + `<div class="r-row r-total"><span>BY CASHIER</span><span></span></div>` +
        Object.entries(zData.byCashier).sort((a, b) => b[1].net - a[1].net)
          .map(([who, cb]) => row(esc(who) + ` (${cb.count})`, peso(cb.net) + " · cash " + peso(cb.cash))).join("")
      : "") +
    `<div class="r-divider"></div>` +
    row("Opening cash", peso(opening)) + row("+ Cash sales", peso(zData.cash)) + row("− Cash refunds", peso(zData.cashRefund)) +
    `<div class="r-row r-total"><span>EXPECTED DRAWER</span><span>${peso(expected)}</span></div>` +
    (variance == null ? "" : row("Counted cash", peso(counted)) +
      `<div class="r-row r-total ${Math.abs(variance) < 0.01 ? "" : "r-void"}"><span>VARIANCE</span><span>${peso(variance)}</span></div>`);
}

function printZReading() {
  const rep = $("zReport");
  if (!rep) return;
  const w = window.open("", "_blank", "width=320,height=600");
  if (!w) return toast("Allow pop-ups to print", "error");
  w.document.write(`<html><head><title>Z-Reading</title><style>
    body{font-family:'Courier New',monospace;font-size:12px;padding:12px;color:#000}
    .c{text-align:center}.b{font-weight:bold}.r-row{display:flex;justify-content:space-between;margin:3px 0}
    .r-total{font-weight:bold;border-top:1px dashed #000;padding-top:4px;margin-top:4px}
    .r-divider{border-top:1px dashed #000;margin:8px 0}.r-void{font-weight:bold}
    </style></head><body>
    <div class="c b">${esc(storeName())}</div>
    <div class="c">Z-Reading — ${new Date().toLocaleString("en-PH")}</div><br>
    ${rep.innerHTML}
    <script>window.onload=function(){window.print();}<\/script>
    </body></html>`);
  w.document.close();
}

/* =====================================================
   REPORTS  (best sellers, by category, 7-day trend)
   ===================================================== */
function renderBars(el, rows) {
  if (!el) return;
  if (!rows.length) { el.innerHTML = `<div class="empty-state">No data yet.</div>`; return; }
  const max = Math.max(...rows.map((r) => r[1]), 1);
  el.innerHTML = rows.map(([label, val, disp]) => `
    <div class="bar-row">
      <div class="bar-label">${esc(String(label))}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, (val / max) * 100)}%"></div></div>
      <div class="bar-val">${esc(String(disp))}</div>
    </div>`).join("");
}

let reportCashier = "all";   // #6 filter reports to one cashier
const cashierNames = () => Array.from(new Set(sales.map((s) => s.cashier).filter(Boolean))).sort();

function renderReportCashierFilter() {
  const sel = $("reportCashier");
  if (!sel) return;
  const names = cashierNames();
  sel.innerHTML = `<option value="all">All cashiers</option>` +
    names.map((n) => `<option value="${esc(n)}" ${n === reportCashier ? "selected" : ""}>${esc(n)}</option>`).join("");
  sel.value = names.includes(reportCashier) ? reportCashier : "all";
}
function setReportCashier(v) { reportCashier = v || "all"; renderReports(); }

function renderReports() {
  renderReportCashierFilter();
  const valid = sales.filter((s) => !s.voided && (reportCashier === "all" || s.cashier === reportCashier));
  const catOf = (it) => (productForItem(it)?.category) || "Other";
  const byProduct = {}, byCategory = {};
  valid.forEach((s) => {
    (s.items || []).forEach((it, i) => {
      const netQty = it.qty - refundedQty(s, i);
      if (netQty <= 0) return;
      const rev = it.price * netQty;
      (byProduct[it.name] = byProduct[it.name] || { qty: 0, rev: 0 });
      byProduct[it.name].qty += netQty; byProduct[it.name].rev += rev;
      byCategory[catOf(it)] = (byCategory[catOf(it)] || 0) + rev;
    });
  });
  const topProducts = Object.entries(byProduct).sort((a, b) => b[1].qty - a[1].qty).slice(0, 10);
  const cats = Object.entries(byCategory).sort((a, b) => b[1] - a[1]);

  // Last 7 days net sales
  const today0 = new Date(); today0.setHours(0, 0, 0, 0);
  const buckets = Array.from({ length: 7 }, (_, i) => {
    const d = new Date(today0); d.setDate(d.getDate() - (6 - i));
    return { label: d.toLocaleDateString("en-PH", { weekday: "short" }), key: d.toDateString(), total: 0 };
  });
  valid.forEach((s) => {
    const b = buckets.find((x) => x.key === new Date(s.date).toDateString());
    if (b) b.total += saleNetTotal(s);
  });

  renderBars($("repProducts"), topProducts.map(([n, v]) => [n, v.qty, v.qty + " sold"]));
  renderBars($("repCategories"), cats.map(([c, v]) => [c, v, peso(v)]));
  renderBars($("repTrend"), buckets.map((b) => [b.label, b.total, peso(b.total)]));

  const totalProfit = valid.reduce((s, x) => s + saleProfit(x), 0);
  const totalNet = valid.reduce((s, x) => s + saleNetTotal(x), 0);
  if ($("repTotalSales")) $("repTotalSales").textContent = peso(totalNet);
  if ($("repTotalProfit")) $("repTotalProfit").textContent = peso(totalProfit);
}

/* =====================================================
   SETTINGS  (#3 backup/restore, #1 change password)
   ===================================================== */
function renderSettings() {
  if ($("setStoreName")) $("setStoreName").value = storeName();
  if ($("setLowStock")) $("setLowStock").value = LOW_STOCK;
  if ($("setReceiptFooter")) $("setReceiptFooter").value = settings.receiptFooter || "";
  if ($("setStoreAddress")) $("setStoreAddress").value = settings.storeAddress || "";
  if ($("setStoreContact")) $("setStoreContact").value = settings.storeContact || "";
  if ($("setStoreTin")) $("setStoreTin").value = settings.storeTin || "";
  if ($("setAutoBackup")) $("setAutoBackup").value = settings.autoBackupDays ?? 7;
  const lb = $("lastBackupInfo");
  if (lb) { const v = localStorage.getItem("lastBackup"); lb.textContent = v ? "Last backup: " + new Date(v).toLocaleString("en-PH") : "No backup yet."; }
  renderUsers();
}

function saveStoreSettings() {
  const name = ($("setStoreName").value || "").trim() || "Sari² Store";
  const low = Math.max(1, Math.floor(Number($("setLowStock").value) || 5));
  const footer = ($("setReceiptFooter")?.value || "").trim() || "Salamat po! 🙏";
  settings = Object.assign({}, settings, {
    storeName: name, lowStock: low, receiptFooter: footer,
    storeAddress: ($("setStoreAddress")?.value || "").trim(),
    storeContact: ($("setStoreContact")?.value || "").trim(),
    storeTin: ($("setStoreTin")?.value || "").trim(),
    autoBackupDays: Math.max(0, Math.floor(Number($("setAutoBackup")?.value) || 0)),
  });
  LOW_STOCK = low;
  safeSave("settings", settings);
  renderSettings();
  toast("Settings saved", "success");
}

function exportData() {
  const data = { exportedAt: new Date().toISOString(), settings, inventory, sales, customers };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "sari2-backup-" + new Date().toISOString().slice(0, 10) + ".json";
  a.click();
  URL.revokeObjectURL(a.href);
  localStorage.setItem("lastBackup", new Date().toISOString());
  toast("Backup downloaded", "success");
}

// Nudge the owner to export if the configured interval has elapsed (0 = off).
function maybeBackupReminder() {
  if (!sales.length || !isOwner()) return;
  const every = Number(settings.autoBackupDays);
  if (!every || every <= 0) return;
  const last = localStorage.getItem("lastBackup");
  const days = last ? (Date.now() - new Date(last).getTime()) / 864e5 : Infinity;
  if (days >= every) setTimeout(() => toast(`It's been a while — export a backup from Settings to protect your data`, ""), 1400);
}

// Surface customers whose utang is past its due date.
function maybeOverdueReminder() {
  if (!isOwner()) return;
  const overdue = customers.filter(isOverdue);
  if (overdue.length) setTimeout(() => toast(`${overdue.length} customer${overdue.length === 1 ? "" : "s"} have overdue utang — see the Utang tab`, "error"), 2200);
}

function triggerImport() { $("importFile").click(); }

/* ---------- #9 Bulk product import from CSV ---------- */
// Minimal RFC-4180-ish CSV parser (handles quotes, commas and newlines in fields).
function parseCSV(text) {
  const rows = []; let row = [], field = "", i = 0, inQ = false;
  text = text.replace(/^﻿/, "");
  while (i < text.length) {
    const ch = text[i];
    if (inQ) {
      if (ch === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else inQ = false; }
      else field += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((c) => c !== "")) rows.push(row);
      row = [];
    } else field += ch;
    i++;
  }
  if (field !== "" || row.length) { row.push(field); if (row.some((c) => c !== "")) rows.push(row); }
  return rows;
}

function triggerProductCsv() { $("productCsvFile")?.click(); }

let pendingCsvProducts = null;
function importProductsCSV(e) {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    e.target.value = "";
    const rows = parseCSV(String(reader.result));
    if (rows.length < 2) return toast("CSV has no data rows", "error");
    const head = rows[0].map((h) => h.trim().toLowerCase());
    const col = (names) => names.map((n) => head.indexOf(n)).find((x) => x >= 0) ?? -1;
    const ci = {
      name: col(["name", "product", "product name"]),
      category: col(["category", "cat"]),
      price: col(["price", "srp"]),
      cost: col(["cost"]),
      stock: col(["stock", "qty", "quantity"]),
      barcode: col(["barcode", "code"]),
      supplier: col(["supplier"]),
      unit: col(["unit"]),
      altName: col(["altname", "alt name", "pack name"]),
      altSize: col(["altsize", "alt size", "pack size"]),
      altPrice: col(["altprice", "alt price", "pack price"]),
    };
    if (ci.name < 0) return toast("CSV needs at least a 'name' column", "error");
    const get = (r, idx) => (idx >= 0 && idx < r.length ? r[idx].trim() : "");
    const parsed = [];
    for (let r = 1; r < rows.length; r++) {
      const row = rows[r];
      const name = get(row, ci.name);
      if (!name) continue;
      const altName = get(row, ci.altName);
      parsed.push({
        id: uid(), name,
        category: get(row, ci.category) || "Other",
        price: Number(get(row, ci.price)) || 0,
        cost: Number(get(row, ci.cost)) || 0,
        stock: Number(get(row, ci.stock)) || 0,
        barcode: get(row, ci.barcode),
        supplier: get(row, ci.supplier),
        unit: get(row, ci.unit) || "pc",
        altUnit: altName ? { name: altName, size: Number(get(row, ci.altSize)) || 1, price: Number(get(row, ci.altPrice)) || 0 } : null,
      });
    }
    if (parsed.length === 0) return toast("No valid products found in CSV", "error");
    pendingCsvProducts = parsed;
    openModal(`
      <div class="modal-head"><h3>Import Products</h3><button class="modal-close" onclick="closeModal()">×</button></div>
      <div class="modal-body">
        <div class="pay-total"><span>Products in file</span><strong>${parsed.length}</strong></div>
        <p class="hint-text">Matching names/barcodes update existing products; the rest are added. Stock from the file replaces current stock.</p>
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button class="btn btn-primary" onclick="applyProductCsv()">Import</button>
      </div>`);
  };
  reader.readAsText(file);
}

function applyProductCsv() {
  if (!pendingCsvProducts) return;
  const list = pendingCsvProducts; pendingCsvProducts = null;
  let added = 0, updated = 0;
  list.forEach((row) => {
    const match = inventory.find((p) =>
      (row.barcode && p.barcode === row.barcode) || p.name.toLowerCase() === row.name.toLowerCase());
    if (match) {
      Object.assign(match, { name: row.name, category: row.category, price: row.price, cost: row.cost, stock: row.stock, barcode: row.barcode || match.barcode, supplier: row.supplier || match.supplier, unit: row.unit, altUnit: row.altUnit });
      match.icon = iconFor(match.category);
      updated++;
    } else {
      inventory.push(Object.assign(row, { icon: iconFor(row.category) }));
      added++;
    }
  });
  normalizeInventory(inventory);
  saveInventory();
  closeModal();
  displayInventory();
  toast(`Imported — ${added} added, ${updated} updated`, "success");
}

let pendingImport = null; // validated backup awaiting the user's confirmation to overwrite
const looksLikeProduct = (p) => p && typeof p === "object" && typeof p.name === "string";

function importData(e) {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    e.target.value = "";
    let data;
    try { data = JSON.parse(reader.result); }
    catch { return toast("That file isn't valid JSON", "error"); }

    // Shape checks: each present section must be the right type, and inventory rows must look like products.
    const hasSection = Array.isArray(data && data.inventory) || Array.isArray(data && data.sales) || Array.isArray(data && data.customers);
    const okInv = !("inventory" in data) || (Array.isArray(data.inventory) && data.inventory.every(looksLikeProduct));
    const okSales = !("sales" in data) || Array.isArray(data.sales);
    const okCust = !("customers" in data) || Array.isArray(data.customers);
    if (!data || typeof data !== "object" || !hasSection || !okInv || !okSales || !okCust) {
      return toast("This doesn't look like a Sari² backup", "error");
    }

    pendingImport = data;
    const counts = `${(data.inventory || []).length} products · ${(data.sales || []).length} sales · ${(data.customers || []).length} customers`;
    const hasExisting = inventory.length || sales.length || customers.length;
    openModal(`
      <div class="modal-head"><h3>Restore Backup</h3><button class="modal-close" onclick="closeModal()">×</button></div>
      <div class="modal-body">
        <p>This backup contains:</p>
        <div class="pay-total"><span>Records</span><strong style="font-size:16px">${counts}</strong></div>
        ${hasExisting ? `<p class="hint-text">⚠️ This will <strong>replace</strong> all current data in this browser. Export a backup first if unsure.</p>` : ""}
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
        <button class="btn btn-primary" onclick="applyImport()">Restore</button>
      </div>`);
  };
  reader.readAsText(file);
}

function applyImport() {
  if (!pendingImport) return;
  const data = pendingImport;
  pendingImport = null;
  if (Array.isArray(data.inventory)) { inventory = normalizeInventory(data.inventory); saveInventory(); }
  if (Array.isArray(data.sales)) { sales = data.sales; saveSales(); }
  if (Array.isArray(data.customers)) { customers = normalizeCustomers(data.customers); saveCustomers(); }
  if (data.settings && typeof data.settings === "object") {
    settings = Object.assign({}, DEFAULT_SETTINGS, data.settings);
    LOW_STOCK = Number(settings.lowStock) > 0 ? Number(settings.lowStock) : 5;
    safeSave("settings", settings);
  }
  closeModal();
  toast("Data restored", "success");
  setView("dashboard");
}

/* =====================================================
   INIT
   ===================================================== */
window.addEventListener("DOMContentLoaded", () => {
  // Login page
  const loginBtn = $("loginBtn");
  if (loginBtn) {
    loginBtn.addEventListener("click", login);
    ["username", "password"].forEach((id) =>
      $(id)?.addEventListener("keydown", (e) => { if (e.key === "Enter") login(); })
    );
    ensureSeedUser();
    if (loginLockRemaining()) showLockCountdown($("error"));
  }

  // Home page
  if ($("productGrid")) {
    const session = currentSession();
    if (session) {
      const initial = (session.user[0] || "A").toUpperCase();
      if ($("userAvatar")) $("userAvatar").textContent = initial;
      if ($("userName")) $("userName").textContent = session.user;
      if ($("userRole")) $("userRole").textContent = session.role;
    }
    if ($("todayDate")) {
      $("todayDate").textContent = new Date().toLocaleDateString("en-PH", { weekday: "long", year: "numeric", month: "long", day: "numeric" });
    }
    applyRoleGating();
    document.querySelectorAll(".nav-item[data-view]").forEach((n) => n.addEventListener("click", () => setView(n.dataset.view)));
    $("productSearch")?.addEventListener("input", debounce(renderProducts, 180));
    $("productSearch")?.addEventListener("keydown", onSearchKey);
    $("inventorySearch")?.addEventListener("input", debounce(displayInventory, 150));
    $("salesSearch")?.addEventListener("input", debounce((e) => setSalesQuery(e.target.value), 180));
    $("importFile")?.addEventListener("change", importData);
    $("productCsvFile")?.addEventListener("change", importProductsCSV);
    if (!scannerSupported()) $("scanBtn")?.style.setProperty("display", "none");

    // Delegated handlers (avoid building onclick strings from user-entered text)
    $("categoryChips")?.addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (chip) setCategory(chip.dataset.cat);
    });
    $("dashRangeChips")?.addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (chip) setDashRange(chip.dataset.dash);
    });
    $("salesFilterChips")?.addEventListener("click", (e) => {
      const chip = e.target.closest(".chip");
      if (chip) setSalesRange(chip.dataset.range);
    });
    $("salesTable")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-act]");
      if (!btn) return;
      if (btn.dataset.act === "more") { salesShown += SALES_PAGE; renderSales(); return; }
      const sale = sales.find((x) => x.id === btn.dataset.sale);
      if (!sale) return;
      if (btn.dataset.act === "view") showReceipt(sale);
      if (btn.dataset.act === "refund") refundSale(sale.id);
      if (btn.dataset.act === "void") voidSale(sale.id);
    });

    updateHeldBadge();
    setView("sell");
    renderCart();
    maybeBackupReminder();
    maybeOverdueReminder();
  }
});

// Register the service worker for offline / installable PWA (no-op if unsupported).
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => navigator.serviceWorker.register("sw.js").catch(() => {}));
}
