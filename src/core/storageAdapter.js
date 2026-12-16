/**
 * @fileoverview Adapter penyimpanan terenkripsi di `localStorage` beserta fitur
 * Export & Import JSON dengan pemulihan defensif terhadap data korup (SYS-10).
 * Hanya menyimpan ciphertext & metadata paket, tidak pernah menyimpan plaintext atau kunci.
 */

import { isValidEnvelopeRecord } from "../crypto/cipherFactory.js";

export const STORAGE_KEY = "cipherchat_encrypted_packets_v1";
const EXPORT_SCHEMA_VERSION = 1;

/**
 * Menyimpan daftar envelope terenkripsi ke `localStorage`.
 *
 * @param {object[]} packets Array record envelope terenkripsi.
 * @param {Storage} [storage] Implementasi Storage (default `window.localStorage`).
 * @returns {{ ok: boolean, count: number, reason?: string }} Status penyimpanan.
 */
export function saveEncryptedPackets(packets, storage = getDefaultStorage()) {
  if (!storage) {
    return { ok: false, count: 0, reason: "localStorage tidak tersedia di environment ini." };
  }

  try {
    const sanitized = Array.isArray(packets) ? packets.filter(isValidEnvelopeRecord) : [];
    const payload = JSON.stringify({
      version: EXPORT_SCHEMA_VERSION,
      updatedAt: Date.now(),
      packets: sanitized
    });
    storage.setItem(STORAGE_KEY, payload);
    return { ok: true, count: sanitized.length };
  } catch (error) {
    return {
      ok: false,
      count: 0,
      reason: `Gagal menyimpan ke storage: ${error instanceof Error ? error.message : String(error)}`
    };
  }
}

/**
 * Memuat daftar envelope terenkripsi dari `localStorage` dengan pemulihan aman jika korup.
 *
 * @param {Storage} [storage] Implementasi Storage (default `window.localStorage`).
 * @returns {{ ok: boolean, packets: object[], recoveredFromCorruption: boolean, reason?: string }} Hasil pembacaan.
 */
export function loadEncryptedPackets(storage = getDefaultStorage()) {
  if (!storage) {
    return {
      ok: false,
      packets: [],
      recoveredFromCorruption: false,
      reason: "localStorage tidak tersedia."
    };
  }

  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (!raw) {
      return { ok: true, packets: [], recoveredFromCorruption: false };
    }

    const parsed = JSON.parse(raw);
    const rawList = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray(parsed.packets)
        ? parsed.packets
        : null;

    if (rawList === null) {
      storage.removeItem(STORAGE_KEY);
      return {
        ok: false,
        packets: [],
        recoveredFromCorruption: true,
        reason: "Struktur data localStorage korup dan telah dipulihkan ke state kosong."
      };
    }

    const validPackets = rawList.filter(isValidEnvelopeRecord);
    if (validPackets.length !== rawList.length) {
      saveEncryptedPackets(validPackets, storage);
      return {
        ok: true,
        packets: validPackets,
        recoveredFromCorruption: true,
        reason: "Sebagian entri storage tidak valid dan telah dibersihkan secara aman."
      };
    }

    return {
      ok: true,
      packets: validPackets,
      recoveredFromCorruption: false
    };
  } catch {
    try {
      storage.removeItem(STORAGE_KEY);
    } catch {
      // Abaikan error sekunder saat pembersihan storage korup.
    }
    return {
      ok: false,
      packets: [],
      recoveredFromCorruption: true,
      reason: "JSON pada localStorage rusak (corrupted storage) dan otomatis dipulihkan."
    };
  }
}

/**
 * Menghapus seluruh data paket terenkripsi di `localStorage`.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {{ ok: boolean, reason?: string }} Status penghapusan.
 */
export function clearEncryptedPackets(storage = getDefaultStorage()) {
  if (!storage) {
    return { ok: false, reason: "localStorage tidak tersedia." };
  }

  try {
    storage.removeItem(STORAGE_KEY);
    return { ok: true };
  } catch (error) {
    return {
      ok: false,
      reason: `Gagal menghapus storage: ${error instanceof Error ? error.message : String(error)}`
    };
  }
}

/**
 * Membentuk string JSON terformat rapi untuk Export file backup ciphertext.
 *
 * @param {object[]} packets Daftar envelope terenkripsi.
 * @returns {string} JSON string siap unduh.
 */
export function exportPacketsAsJson(packets) {
  const validPackets = Array.isArray(packets) ? packets.filter(isValidEnvelopeRecord) : [];
  return JSON.stringify(
    {
      application: "CipherChat",
      version: EXPORT_SCHEMA_VERSION,
      exportedAt: new Date().toISOString(),
      packetCount: validPackets.length,
      packets: validPackets
    },
    null,
    2
  );
}

/**
 * Memvalidasi dan mem-parse isi file JSON hasil Import secara aman (`try-catch`).
 *
 * @param {string} rawJsonText Konten mentah file JSON.
 * @returns {{ ok: boolean, packets?: object[], reason?: string }} Hasil validasi impor.
 */
export function parseImportedPacketsJson(rawJsonText) {
  try {
    const parsed = JSON.parse(String(rawJsonText ?? ""));
    const candidateList = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray(parsed.packets)
        ? parsed.packets
        : null;

    if (candidateList === null) {
      return {
        ok: false,
        reason: "Format JSON tidak valid: harus berupa array paket atau objek dengan properti `packets`."
      };
    }

    const validPackets = candidateList.filter(isValidEnvelopeRecord);
    if (candidateList.length > 0 && validPackets.length === 0) {
      return {
        ok: false,
        reason: "Tidak ada record envelope valid dalam file JSON yang diimpor."
      };
    }

    if (validPackets.length !== candidateList.length) {
      return {
        ok: false,
        reason: `File JSON mengandung ${candidateList.length - validPackets.length} entri rusak/tidak sesuai skema.`
      };
    }

    return {
      ok: true,
      packets: validPackets
    };
  } catch {
    return {
      ok: false,
      reason: "File JSON tidak valid atau tidak dapat di-parse."
    };
  }
}

/**
 * Mengambil isi mentah JSON dari `localStorage` untuk ditampilkan di panel inspeksi.
 *
 * @param {Storage} [storage] Implementasi Storage.
 * @returns {string} Teks JSON rapi atau keterangan kosong/error.
 */
export function inspectStorageRaw(storage = getDefaultStorage()) {
  if (!storage) {
    return "localStorage tidak tersedia.";
  }

  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (!raw) {
      return "Storage kosong (0 paket tersimpan).";
    }
    const parsed = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return "Peringatan: Data mentah di localStorage gagal di-parse sebagai JSON valid.";
  }
}

function getDefaultStorage() {
  if (typeof globalThis.localStorage !== "undefined") {
    return globalThis.localStorage;
  }
  return null;
}
