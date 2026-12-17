/**
 * @fileoverview Adapter penyimpanan persisten VeriSeal di `localStorage` beserta
 * fitur Export/Import JSON, Smart Pre-Seeding, dan pemulihan defensif terhadap storage korup.
 * Menyimpan kunci brand aktif, katalog produk + status revoked + lifecycle trail,
 * token klaim, log insiden pemalsuan, dan koleksi barang asli pembeli.
 */

import { CIPHER_MODES, DEFAULT_KEYS } from "../crypto/cipherFactory.js";
import { seedInitialRegistry } from "./productService.js";

export const REGISTRY_STORAGE_KEY = "veriseal_registry_state_v1";
const SCHEMA_VERSION = 2;

/**
 * Membentuk state registry default (dengan Smart Pre-Seeding 3 produk awal secara default).
 *
 * @param {{ withSeed?: boolean }} [options] Opsi pengisian data awal.
 * @returns {object} State awal registry.
 */
export function createDefaultRegistryState({ withSeed = true } = {}) {
  if (withSeed) {
    const seeded = seedInitialRegistry(DEFAULT_KEYS[CIPHER_MODES.DYNAMIC_SUB]);
    return {
      version: SCHEMA_VERSION,
      updatedAt: Date.now(),
      ...seeded
    };
  }

  return {
    version: SCHEMA_VERSION,
    updatedAt: Date.now(),
    activeAlgorithm: CIPHER_MODES.DYNAMIC_SUB,
    activeBrandKey: DEFAULT_KEYS[CIPHER_MODES.DYNAMIC_SUB],
    products: [],
    claimedTokens: [],
    buyerCollections: {},
    securityIncidents: [],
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
 * Memuat state registry dari `localStorage`. Jika kunjungan pertama (kosong), menjalankan
 * Smart Pre-Seeding 3 produk awal lalu menyimpannya; jika korup, memulihkan ke state aman.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{
 *   ok: boolean,
 *   state: object,
 *   seededInitial: boolean,
 *   recoveredFromCorruption: boolean,
 *   reason?: string
 * }} Hasil pembacaan.
 */
export function loadRegistryState(storage = getDefaultStorage()) {
  if (!storage) {
    return {
      ok: false,
      state: createDefaultRegistryState({ withSeed: true }),
      seededInitial: true,
      recoveredFromCorruption: false,
      reason: "localStorage tidak tersedia."
    };
  }

  try {
    const raw = storage.getItem(REGISTRY_STORAGE_KEY);
    if (!raw) {
      const seededState = createDefaultRegistryState({ withSeed: true });
      saveRegistryState(seededState, storage);
      return {
        ok: true,
        state: seededState,
        seededInitial: true,
        recoveredFromCorruption: false
      };
    }

    const parsed = JSON.parse(raw);
    if (!isValidRegistryObject(parsed)) {
      storage.removeItem(REGISTRY_STORAGE_KEY);
      const recoveredState = createDefaultRegistryState({ withSeed: true });
      saveRegistryState(recoveredState, storage);
      return {
        ok: false,
        state: recoveredState,
        seededInitial: true,
        recoveredFromCorruption: true,
        reason: "Struktur data localStorage korup dan dipulihkan ke state awal yang aman."
      };
    }

    return {
      ok: true,
      state: sanitizeRegistryState(parsed),
      seededInitial: false,
      recoveredFromCorruption: false
    };
  } catch {
    try {
      storage.removeItem(REGISTRY_STORAGE_KEY);
    } catch {
      // Abaikan error sekunder saat pembersihan.
    }
    const recoveredState = createDefaultRegistryState({ withSeed: true });
    saveRegistryState(recoveredState, storage);
    return {
      ok: false,
      state: recoveredState,
      seededInitial: true,
      recoveredFromCorruption: true,
      reason: "Data JSON di localStorage rusak (corrupted storage) dan otomatis dipulihkan."
    };
  }
}

/**
 * Menghapus seluruh isi registry di `localStorage` dan melakukan pre-seeding ulang 3 produk contoh.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{ ok: boolean, state: object, reason?: string }} State hasil reset.
 */
export function resetRegistryToSeed(storage = getDefaultStorage()) {
  const seededState = createDefaultRegistryState({ withSeed: true });
  if (!storage) {
    return { ok: false, state: seededState, reason: "localStorage tidak tersedia." };
  }

  try {
    storage.removeItem(REGISTRY_STORAGE_KEY);
    saveRegistryState(seededState, storage);
    return { ok: true, state: seededState };
  } catch (error) {
    return {
      ok: false,
      state: seededState,
      reason: `Gagal mereset storage: ${error instanceof Error ? error.message : String(error)}`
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

  const products = Array.isArray(raw?.products)
    ? raw.products.filter(isValidProductRecord).map(normalizeProductRecord)
    : [];

  const claimedTokens = Array.isArray(raw?.claimedTokens)
    ? raw.claimedTokens.filter(isValidClaimedTokenRecord)
    : [];

  const verificationHistory = Array.isArray(raw?.verificationHistory)
    ? raw.verificationHistory.filter(isValidVerificationHistoryRecord)
    : [];

  const securityIncidents = Array.isArray(raw?.securityIncidents)
    ? raw.securityIncidents.filter(isValidIncidentRecord).map(normalizeIncidentRecord)
    : [];

  const buyerCollections = sanitizeBuyerCollections(raw?.buyerCollections);

  return {
    version: SCHEMA_VERSION,
    updatedAt: Number.isFinite(raw?.updatedAt) ? raw.updatedAt : Date.now(),
    activeAlgorithm,
    activeBrandKey,
    products,
    claimedTokens,
    buyerCollections,
    securityIncidents,
    verificationHistory
  };
}

function normalizeProductRecord(item) {
  const history = Array.isArray(item.history)
    ? item.history.filter(
        (ev) =>
          ev &&
          typeof ev === "object" &&
          typeof ev.event === "string" &&
          typeof ev.timestamp === "number"
      )
    : [];

  return {
    ...item,
    revoked: Boolean(item.revoked),
    revokedReason: typeof item.revokedReason === "string" ? item.revokedReason : "",
    history
  };
}

function normalizeIncidentRecord(item) {
  const hasReport =
    item.sellerReport &&
    typeof item.sellerReport === "object" &&
    typeof item.sellerReport.storeName === "string";

  return {
    id: item.id,
    timestamp: item.timestamp,
    buyerAccount: typeof item.buyerAccount === "string" ? item.buyerAccount : "pembeli",
    threatType: item.threatType,
    productName: typeof item.productName === "string" ? item.productName : "-",
    serial: typeof item.serial === "string" ? item.serial : "-",
    codeSnippet: typeof item.codeSnippet === "string" ? item.codeSnippet : "",
    sellerReport: hasReport
      ? {
          storeName: item.sellerReport.storeName,
          note: typeof item.sellerReport.note === "string" ? item.sellerReport.note : "-",
          submittedAt: Number.isFinite(item.sellerReport.submittedAt)
            ? item.sellerReport.submittedAt
            : item.timestamp
        }
      : null
  };
}

function sanitizeBuyerCollections(rawCollections) {
  if (!rawCollections || typeof rawCollections !== "object" || Array.isArray(rawCollections)) {
    return {};
  }

  const sanitized = {};
  for (const [account, items] of Object.entries(rawCollections)) {
    if (Array.isArray(items)) {
      sanitized[account] = items.filter(
        (entry) =>
          entry &&
          typeof entry === "object" &&
          typeof entry.name === "string" &&
          typeof entry.serial === "string" &&
          typeof entry.claimedAt === "number"
      );
    }
  }
  return sanitized;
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

function isValidIncidentRecord(item) {
  return (
    item !== null &&
    typeof item === "object" &&
    typeof item.id === "string" &&
    typeof item.threatType === "string" &&
    typeof item.timestamp === "number"
  );
}

function getDefaultStorage() {
  if (typeof globalThis.localStorage !== "undefined") {
    return globalThis.localStorage;
  }
  return null;
}
