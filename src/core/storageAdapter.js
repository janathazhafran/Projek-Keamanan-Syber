/**
 * @fileoverview Adapter penyimpanan persisten VeriSeal di `localStorage` beserta
 * fitur Export/Import JSON dan pemulihan defensif terhadap storage korup (SYS-07).
 * Menyimpan konfigurasi kunci brand aktif, katalog produk, token klaim anti-kloning,
 * dan riwayat pengecekan pembeli.
 */

import { CIPHER_MODES, DEFAULT_KEYS } from "../crypto/cipherFactory.js";

export const REGISTRY_STORAGE_KEY = "veriseal_registry_state_v1";
const SCHEMA_VERSION = 1;

/**
 * Membentuk state default bersih saat aplikasi pertama dibuka atau direset.
 *
 * @returns {object} State awal registry.
 */
export function createDefaultRegistryState() {
  return {
    version: SCHEMA_VERSION,
    updatedAt: Date.now(),
    activeAlgorithm: CIPHER_MODES.DYNAMIC_SUB,
    activeBrandKey: DEFAULT_KEYS[CIPHER_MODES.DYNAMIC_SUB],
    products: [],
    claimedTokens: [],
    verificationHistory: []
  };
}

/**
 * Menyimpan seluruh state registry ke `localStorage` secara defensif.
 *
 * @param {object} state State aplikasi VeriSeal.
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{ ok: boolean, reason?: string }} Status penyimpanan.
 */
export function saveRegistryState(state, storage = getDefaultStorage()) {
  if (!storage) {
    return { ok: false, reason: "localStorage tidak tersedia." };
  }

  try {
    const sanitized = sanitizeRegistryState(state);
    sanitized.updatedAt = Date.now();
    storage.setItem(REGISTRY_STORAGE_KEY, JSON.stringify(sanitized));
    return { ok: true };
  } catch (error) {
    return {
      ok: false,
      reason: `Gagal menyimpan ke storage: ${error instanceof Error ? error.message : String(error)}`
    };
  }
}

/**
 * Memuat state registry dari `localStorage` dan memulihkan state aman jika korup (SYS-07).
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{ ok: boolean, state: object, recoveredFromCorruption: boolean, reason?: string }} Hasil pembacaan.
 */
export function loadRegistryState(storage = getDefaultStorage()) {
  if (!storage) {
    return {
      ok: false,
      state: createDefaultRegistryState(),
      recoveredFromCorruption: false,
      reason: "localStorage tidak tersedia."
    };
  }

  try {
    const raw = storage.getItem(REGISTRY_STORAGE_KEY);
    if (!raw) {
      return {
        ok: true,
        state: createDefaultRegistryState(),
        recoveredFromCorruption: false
      };
    }

    const parsed = JSON.parse(raw);
    if (!isValidRegistryObject(parsed)) {
      storage.removeItem(REGISTRY_STORAGE_KEY);
      return {
        ok: false,
        state: createDefaultRegistryState(),
        recoveredFromCorruption: true,
        reason: "Struktur data localStorage korup dan dipulihkan ke state awal yang aman."
      };
    }

    return {
      ok: true,
      state: sanitizeRegistryState(parsed),
      recoveredFromCorruption: false
    };
  } catch {
    try {
      storage.removeItem(REGISTRY_STORAGE_KEY);
    } catch {
      // Abaikan error sekunder saat pembersihan.
    }
    return {
      ok: false,
      state: createDefaultRegistryState(),
      recoveredFromCorruption: true,
      reason: "Data JSON di localStorage rusak (corrupted storage) dan otomatis dipulihkan."
    };
  }
}

/**
 * Menghapus seluruh isi registry dari `localStorage`.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{ ok: boolean, reason?: string }} Status penghapusan.
 */
export function clearRegistryState(storage = getDefaultStorage()) {
  if (!storage) {
    return { ok: false, reason: "localStorage tidak tersedia." };
  }

  try {
    storage.removeItem(REGISTRY_STORAGE_KEY);
    return { ok: true };
  } catch (error) {
    return {
      ok: false,
      reason: `Gagal menghapus storage: ${error instanceof Error ? error.message : String(error)}`
    };
  }
}

/**
 * Mengembalikan string JSON mentah dari `localStorage` untuk panel inspeksi.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {string} JSON terformat atau status kosong/peringatan.
 */
export function inspectRegistryRaw(storage = getDefaultStorage()) {
  if (!storage) {
    return "localStorage tidak tersedia.";
  }

  try {
    const raw = storage.getItem(REGISTRY_STORAGE_KEY);
    if (!raw) {
      return "Storage kosong (belum ada produk atau klaim tersimpan).";
    }
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return "Peringatan: Data mentah di localStorage gagal di-parse sebagai JSON valid.";
  }
}

/**
 * Membentuk string JSON terformat rapi untuk Export cadangan registry.
 *
 * @param {object} state State registry aktif.
 * @returns {string} String JSON siap unduh.
 */
export function exportRegistryAsJson(state) {
  const clean = sanitizeRegistryState(state);
  return JSON.stringify(
    {
      application: "VeriSeal",
      ...clean,
      exportedAt: new Date().toISOString()
    },
    null,
    2
  );
}

/**
 * Mem-parse dan memvalidasi berkas JSON hasil Import secara aman (`try-catch`).
 *
 * @param {string} rawJsonText Konten mentah file JSON.
 * @returns {{ ok: boolean, state?: object, reason?: string }} Hasil validasi impor.
 */
export function parseImportedRegistryJson(rawJsonText) {
  try {
    const parsed = JSON.parse(String(rawJsonText ?? ""));
    if (!isValidRegistryObject(parsed)) {
      return {
        ok: false,
        reason: "Skema file JSON tidak valid untuk VeriSeal Registry."
      };
    }

    const sanitized = sanitizeRegistryState(parsed);
    if (Array.isArray(parsed.products) && sanitized.products.length !== parsed.products.length) {
      return {
        ok: false,
        reason: "File JSON mengandung entri produk yang rusak atau tidak lengkap."
      };
    }

    return {
      ok: true,
      state: sanitized
    };
  } catch {
    return {
      ok: false,
      reason: "File JSON rusak atau tidak dapat di-parse."
    };
  }
}

function isValidRegistryObject(candidate) {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    return false;
  }

  return Array.isArray(candidate.products) && Array.isArray(candidate.claimedTokens);
}

function sanitizeRegistryState(raw) {
  const validAlgos = new Set(Object.values(CIPHER_MODES));
  const activeAlgorithm = validAlgos.has(raw?.activeAlgorithm)
    ? raw.activeAlgorithm
    : CIPHER_MODES.DYNAMIC_SUB;

  const activeBrandKey =
    typeof raw?.activeBrandKey === "string" && raw.activeBrandKey.length > 0
      ? raw.activeBrandKey
      : DEFAULT_KEYS[activeAlgorithm];

  const products = Array.isArray(raw?.products) ? raw.products.filter(isValidProductRecord) : [];
  const claimedTokens = Array.isArray(raw?.claimedTokens)
    ? raw.claimedTokens.filter(isValidClaimedTokenRecord)
    : [];
  const verificationHistory = Array.isArray(raw?.verificationHistory)
    ? raw.verificationHistory.filter(isValidVerificationHistoryRecord)
    : [];

  return {
    version: SCHEMA_VERSION,
    updatedAt: Number.isFinite(raw?.updatedAt) ? raw.updatedAt : Date.now(),
    activeAlgorithm,
    activeBrandKey,
    products,
    claimedTokens,
    verificationHistory
  };
}

function isValidProductRecord(item) {
  return (
    item !== null &&
    typeof item === "object" &&
    typeof item.id === "string" &&
    typeof item.name === "string" &&
    typeof item.category === "string" &&
    typeof item.serial === "string" &&
    typeof item.batch === "string" &&
    typeof item.price === "string" &&
    typeof item.algorithm === "string" &&
    typeof item.code === "string" &&
    typeof item.createdAt === "number" &&
    (item.claimedAt === null || typeof item.claimedAt === "number")
  );
}

function isValidClaimedTokenRecord(item) {
  return (
    item !== null &&
    typeof item === "object" &&
    typeof item.token === "string" &&
    item.token.length > 0 &&
    typeof item.claimedAt === "number" &&
    Number.isFinite(item.claimedAt)
  );
}

function isValidVerificationHistoryRecord(item) {
  return (
    item !== null &&
    typeof item === "object" &&
    typeof item.status === "string" &&
    typeof item.summary === "string" &&
    typeof item.checkedAt === "number"
  );
}

function getDefaultStorage() {
  if (typeof globalThis.localStorage !== "undefined") {
    return globalThis.localStorage;
  }
  return null;
}
