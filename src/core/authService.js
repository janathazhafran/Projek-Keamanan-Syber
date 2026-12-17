/**
 * @fileoverview Layanan autentikasi Role-Based & penjaga otorisasi VeriSeal.
 * Mengelola akun demo Admin Pabrik vs Pembeli serta persistensi sesi di sessionStorage.
 */

export const ROLES = Object.freeze({
  ADMIN: "ADMIN_PABRIK",
  BUYER: "PEMBELI"
});

export const SESSION_STORAGE_KEY = "veriseal_active_session_v1";

export const DEMO_ACCOUNTS = Object.freeze([
  {
    username: "admin",
    password: "admin123",
    role: ROLES.ADMIN,
    displayName: "Admin Pabrik"
  },
  {
    username: "pembeli",
    password: "user123",
    role: ROLES.BUYER,
    displayName: "Portal Pembeli"
  }
]);

/**
 * Memverifikasi kredensial login dan menyimpan sesi ke `sessionStorage`.
 *
 * @param {string} rawUsername Username input.
 * @param {string} rawPassword Password input.
 * @param {Storage} [sessionStore] Implementasi Storage sesi (default `globalThis.sessionStorage`).
 * @returns {{ ok: boolean, session?: object, reason?: string }} Hasil login.
 */
export function loginWithCredentials(
  rawUsername,
  rawPassword,
  sessionStore = getDefaultSessionStorage()
) {
  const username = String(rawUsername ?? "").trim().toLowerCase();
  const password = String(rawPassword ?? "");

  if (username.length === 0 || password.length === 0) {
    return {
      ok: false,
      reason: "Username dan password wajib diisi."
    };
  }

  const matched = DEMO_ACCOUNTS.find(
    (account) => account.username === username && account.password === password
  );

  if (!matched) {
    return {
      ok: false,
      reason: "Username atau password tidak sesuai dengan akun terdaftar."
    };
  }

  const session = {
    username: matched.username,
    role: matched.role,
    displayName: matched.displayName,
    loggedInAt: Date.now()
  };

  saveSession(session, sessionStore);
  return { ok: true, session };
}

/**
 * Memuat sesi login aktif dari `sessionStorage` secara aman (`try-catch`).
 *
 * @param {Storage} [sessionStore] Implementasi Storage sesi.
 * @returns {object|null} Objek sesi valid atau null jika belum login / korup.
 */
export function loadActiveSession(sessionStore = getDefaultSessionStorage()) {
  if (!sessionStore) {
    return null;
  }

  try {
    const raw = sessionStore.getItem(SESSION_STORAGE_KEY);
    if (!raw) {
      return null;
    }

    const parsed = JSON.parse(raw);
    const validRoles = new Set(Object.values(ROLES));
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.username === "string" &&
      validRoles.has(parsed.role) &&
      typeof parsed.displayName === "string"
    ) {
      return parsed;
    }

    sessionStore.removeItem(SESSION_STORAGE_KEY);
    return null;
  } catch {
    try {
      sessionStore.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // Abaikan error sekunder saat membersihkan sesi korup.
    }
    return null;
  }
}

/**
 * Menghapus sesi aktif saat pengguna logout.
 *
 * @param {Storage} [sessionStore] Implementasi Storage sesi.
 */
export function logoutSession(sessionStore = getDefaultSessionStorage()) {
  if (!sessionStore) {
    return;
  }

  try {
    sessionStore.removeItem(SESSION_STORAGE_KEY);
  } catch {
    // Abaikan jika storage diblokir.
  }
}

/**
 * Memastikan aksi sensitif pabrik hanya dapat dijalankan oleh peran `ADMIN_PABRIK` (SYS-01).
 *
 * @param {object|null} session Sesi aktif pengguna.
 * @returns {{ authorized: boolean, reason?: string }} Hasil pemeriksaan otorisasi.
 */
export function assertAdminRole(session) {
  if (!session || session.role !== ROLES.ADMIN) {
    return {
      authorized: false,
      reason: "Akses ditolak: aksi ini hanya diizinkan untuk peran ADMIN_PABRIK."
    };
  }
  return { authorized: true };
}

function saveSession(session, sessionStore) {
  if (!sessionStore) {
    return;
  }

  try {
    sessionStore.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
  } catch {
    // Abaikan jika kuota sessionStorage terbatas.
  }
}

function getDefaultSessionStorage() {
  if (typeof globalThis.sessionStorage !== "undefined") {
    return globalThis.sessionStorage;
  }
  return null;
}
