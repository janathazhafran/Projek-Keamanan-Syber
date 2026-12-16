/**
 * @fileoverview Router algoritma kriptografi, validasi kunci per mode, dan pembentuk
 * serta parser JSON envelope transportasi paket tanpa ketergantungan DOM.
 */

import { decryptCaesar, encryptCaesar, validateCaesarKey } from "./caesar.js";
import { decryptDynamicSub, encryptDynamicSub, validateDynamicSubKey } from "./dynamicSub.js";
import { decryptVigenere, encryptVigenere, validateVigenereKey } from "./vigenere.js";

export const CIPHER_MODES = Object.freeze({
  CAESAR: "caesar",
  VIGENERE: "vigenere",
  DYNAMIC_SUB: "dynamic-sub"
});

export const DEFAULT_KEYS = Object.freeze({
  [CIPHER_MODES.CAESAR]: "3",
  [CIPHER_MODES.VIGENERE]: "CIPHERKEY",
  [CIPHER_MODES.DYNAMIC_SUB]: "CIPHER-KEY-2026"
});

export const CIPHER_LABELS = Object.freeze({
  [CIPHER_MODES.CAESAR]: "Caesar Cipher (mod 26)",
  [CIPHER_MODES.VIGENERE]: "Vigenère Cipher (mod 26)",
  [CIPHER_MODES.DYNAMIC_SUB]: "Dynamic Salted Autokey (mod 95)"
});

/**
 * Memvalidasi kunci berdasarkan mode algoritma yang dipilih.
 *
 * @param {string} algorithm Salah satu nilai pada `CIPHER_MODES`.
 * @param {string|number} rawKey Input kunci mentah.
 * @returns {{ valid: boolean, normalizedKey: string|number|null, message: string }} Hasil validasi.
 */
export function validateKeyForMode(algorithm, rawKey) {
  switch (algorithm) {
    case CIPHER_MODES.CAESAR:
      return validateCaesarKey(rawKey);
    case CIPHER_MODES.VIGENERE:
      return validateVigenereKey(rawKey);
    case CIPHER_MODES.DYNAMIC_SUB:
      return validateDynamicSubKey(rawKey);
    default:
      return {
        valid: false,
        normalizedKey: null,
        message: `Algoritma tidak dikenal: ${String(algorithm)}.`
      };
  }
}

/**
 * Mengenkripsi plaintext menggunakan algoritma dan kunci terpilih.
 *
 * @param {string} algorithm Mode cipher (`caesar`, `vigenere`, `dynamic-sub`).
 * @param {string} plaintext Pesan asli.
 * @param {string|number} rawKey Kunci enkripsi.
 * @param {{ salt?: string, timestamp?: number }} [options] Opsi tambahan untuk dynamic-sub.
 * @returns {{
 *   ok: boolean,
 *   algorithm: string,
 *   ciphertext?: string,
 *   salt?: string,
 *   timestamp?: number,
 *   reason?: string
 * }} Hasil enkripsi terstandar.
 */
export function encryptWithMode(algorithm, plaintext, rawKey, options = {}) {
  const keyValidation = validateKeyForMode(algorithm, rawKey);
  if (!keyValidation.valid) {
    return {
      ok: false,
      algorithm,
      reason: keyValidation.message
    };
  }

  const timestamp = Number.isFinite(options.timestamp) ? options.timestamp : Date.now();

  switch (algorithm) {
    case CIPHER_MODES.CAESAR:
      return {
        ok: true,
        algorithm,
        ciphertext: encryptCaesar(plaintext, keyValidation.normalizedKey),
        timestamp
      };
    case CIPHER_MODES.VIGENERE:
      return {
        ok: true,
        algorithm,
        ciphertext: encryptVigenere(plaintext, keyValidation.normalizedKey),
        timestamp
      };
    case CIPHER_MODES.DYNAMIC_SUB: {
      const result = encryptDynamicSub(plaintext, keyValidation.normalizedKey, {
        salt: options.salt,
        timestamp
      });
      return {
        ok: true,
        algorithm,
        ciphertext: result.ciphertext,
        salt: result.salt,
        timestamp: result.timestamp
      };
    }
    default:
      return {
        ok: false,
        algorithm,
        reason: `Algoritma tidak didukung: ${String(algorithm)}.`
      };
  }
}

/**
 * Mendekripsi ciphertext sesuai algoritma dan kunci terpilih.
 *
 * @param {string} algorithm Mode cipher (`caesar`, `vigenere`, `dynamic-sub`).
 * @param {string} ciphertext Teks tersandi yang diterima.
 * @param {string|number} rawKey Kunci dekripsi.
 * @returns {{
 *   ok: boolean,
 *   status: string,
 *   algorithm: string,
 *   plaintext?: string,
 *   salt?: string,
 *   timestamp?: number,
 *   replayToken?: string,
 *   reason?: string
 * }} Hasil dekripsi terstandar.
 */
export function decryptWithMode(algorithm, ciphertext, rawKey) {
  const keyValidation = validateKeyForMode(algorithm, rawKey);
  if (!keyValidation.valid) {
    return {
      ok: false,
      status: "INVALID_KEY",
      algorithm,
      reason: keyValidation.message
    };
  }

  switch (algorithm) {
    case CIPHER_MODES.CAESAR:
      return {
        ok: true,
        status: "VERIFIED",
        algorithm,
        plaintext: decryptCaesar(ciphertext, keyValidation.normalizedKey)
      };
    case CIPHER_MODES.VIGENERE:
      return {
        ok: true,
        status: "VERIFIED",
        algorithm,
        plaintext: decryptVigenere(ciphertext, keyValidation.normalizedKey)
      };
    case CIPHER_MODES.DYNAMIC_SUB: {
      const result = decryptDynamicSub(ciphertext, keyValidation.normalizedKey);
      return {
        ...result,
        algorithm
      };
    }
    default:
      return {
        ok: false,
        status: "INVALID_KEY",
        algorithm,
        reason: `Algoritma tidak didukung: ${String(algorithm)}.`
      };
  }
}

/**
 * Membentuk objek envelope JSON standar untuk transmisi dan penyimpanan terenkripsi
 * tanpa menyertakan plaintext maupun kunci rahasia.
 *
 * @param {{
 *   packetId: string,
 *   direction: "CLIENT_TO_BOT"|"BOT_TO_CLIENT",
 *   algorithm: string,
 *   ciphertext: string,
 *   timestamp: number,
 *   status?: string,
 *   tampered?: boolean,
 *   replayed?: boolean
 * }} params Data metadata paket.
 * @returns {object} Envelope terstandar.
 */
export function createPacketEnvelope({
  packetId,
  direction,
  algorithm,
  ciphertext,
  timestamp,
  status = "IN_TRANSIT",
  tampered = false,
  replayed = false
}) {
  return {
    packetId: String(packetId),
    direction: String(direction),
    algorithm: String(algorithm),
    ciphertext: String(ciphertext),
    timestamp: Number(timestamp),
    status: String(status),
    tampered: Boolean(tampered),
    replayed: Boolean(replayed)
  };
}

/**
 * Mem-parse string JSON envelope secara defensif dengan validasi tipe field wajib.
 *
 * @param {string} rawJson String JSON mentah.
 * @returns {{ ok: boolean, data?: object, reason?: string }} Hasil parsing aman.
 */
export function parsePacketEnvelopeJson(rawJson) {
  try {
    const parsed = JSON.parse(String(rawJson ?? ""));
    if (!isValidEnvelopeRecord(parsed)) {
      return {
        ok: false,
        reason: "Skema JSON envelope paket tidak valid."
      };
    }
    return { ok: true, data: parsed };
  } catch {
    return {
      ok: false,
      reason: "Format JSON envelope tidak dapat di-parse."
    };
  }
}

/**
 * Memvalidasi struktur satu record envelope paket hasil storage atau import JSON.
 *
 * @param {unknown} candidate Objek kandidat record.
 * @returns {boolean} True jika field wajib valid.
 */
export function isValidEnvelopeRecord(candidate) {
  if (candidate === null || typeof candidate !== "object") {
    return false;
  }

  const validAlgorithms = new Set(Object.values(CIPHER_MODES));
  return (
    typeof candidate.packetId === "string" &&
    candidate.packetId.length > 0 &&
    (candidate.direction === "CLIENT_TO_BOT" || candidate.direction === "BOT_TO_CLIENT") &&
    validAlgorithms.has(candidate.algorithm) &&
    typeof candidate.ciphertext === "string" &&
    typeof candidate.timestamp === "number" &&
    Number.isFinite(candidate.timestamp)
  );
}
