/**
 * @fileoverview Router algoritma VeriSeal, manajemen prefix kode tag (`CSR::`, `VIG::`, `DYN::`),
 * validasi kunci per mode, dan parser payload produk tanpa ketergantungan DOM.
 */

import { decryptCaesar, encryptCaesar, validateCaesarKey } from "./caesar.js";
import { decryptDynamicSub, encryptDynamicSub, validateDynamicSubKey } from "./dynamicSub.js";
import { decryptVigenere, encryptVigenere, validateVigenereKey } from "./vigenere.js";

export const CIPHER_MODES = Object.freeze({
  CAESAR: "caesar",
  VIGENERE: "vigenere",
  DYNAMIC_SUB: "dynamic-sub"
});

export const PROTOCOL_PREFIXES = Object.freeze({
  [CIPHER_MODES.CAESAR]: "CSR::",
  [CIPHER_MODES.VIGENERE]: "VIG::",
  [CIPHER_MODES.DYNAMIC_SUB]: "DYN::"
});

export const DEFAULT_KEYS = Object.freeze({
  [CIPHER_MODES.CAESAR]: "3",
  [CIPHER_MODES.VIGENERE]: "VERISEALKEY",
  [CIPHER_MODES.DYNAMIC_SUB]: "VSEAL-MASTER-2026"
});

export const CIPHER_LABELS = Object.freeze({
  [CIPHER_MODES.CAESAR]: "Caesar Cipher (mod 26)",
  [CIPHER_MODES.VIGENERE]: "Vigenère Cipher (mod 26)",
  [CIPHER_MODES.DYNAMIC_SUB]: "Dynamic Salted Autokey (mod 94)"
});

const PREFIX_TO_MODE = Object.freeze({
  "CSR::": CIPHER_MODES.CAESAR,
  "VIG::": CIPHER_MODES.VIGENERE,
  "DYN::": CIPHER_MODES.DYNAMIC_SUB
});

/**
 * Memvalidasi kunci brand sesuai mode algoritma.
 *
 * @param {string} algorithm Mode cipher.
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
 * Mem-parse string kode label produk dan mengekstrak algoritma beserta isi ciphertext.
 * Melakukan `.trim()` untuk menoleransi spasi berlebih di awal/akhir saat copy-paste.
 *
 * @param {string} rawCode Kode label tag yang ditempel atau diperiksa.
 * @returns {{
 *   ok: boolean,
 *   algorithm?: string,
 *   prefix?: string,
 *   payload?: string,
 *   status?: string,
 *   reason?: string
 * }} Hasil parsing prefix protokol.
 */
export function parseTagCode(rawCode) {
  const trimmed = String(rawCode ?? "").trim();
  if (trimmed.length === 0) {
    return {
      ok: false,
      status: "INVALID_FORMAT",
      reason: "Kode tag produk masih kosong."
    };
  }

  for (const [prefix, algorithm] of Object.entries(PREFIX_TO_MODE)) {
    if (trimmed.startsWith(prefix)) {
      const payload = trimmed.slice(prefix.length);
      if (payload.length === 0) {
        return {
          ok: false,
          status: "INVALID_FORMAT",
          reason: `Prefix ${prefix} ditemukan, namun isi kode tag kosong.`
        };
      }
      return {
        ok: true,
        algorithm,
        prefix,
        payload
      };
    }
  }

  return {
    ok: false,
    status: "INVALID_FORMAT",
    reason: "Format kode tidak dikenal. Kode wajib diawali CSR::, VIG::, atau DYN::."
  };
}

/**
 * Menghapus prefix protokol dari kode tag untuk keperluan analisis frekuensi/entropi.
 *
 * @param {string} rawCode Kode berprefix atau payload mentah.
 * @returns {string} Isi ciphertext tanpa prefix protokol.
 */
export function stripProtocolPrefix(rawCode) {
  const trimmed = String(rawCode ?? "").trim();
  for (const prefix of Object.keys(PREFIX_TO_MODE)) {
    if (trimmed.startsWith(prefix)) {
      return trimmed.slice(prefix.length);
    }
  }
  return trimmed;
}

/**
 * Mengenkapulasi data produk mewah dan mengenkripsinya menjadi kode label berprefix.
 *
 * @param {string} algorithm Mode cipher (`caesar`, `vigenere`, `dynamic-sub`).
 * @param {{ name: string, category: string, serial: string, batch: string, price: string }} productData Data barang.
 * @param {string|number} rawKey Kunci enkripsi brand.
 * @param {{ salt?: string, timestamp?: number }} [options] Opsi deterministik untuk pengujian.
 * @returns {{
 *   ok: boolean,
 *   algorithm: string,
 *   prefix?: string,
 *   code?: string,
 *   payload?: string,
 *   salt?: string,
 *   timestamp?: number,
 *   reason?: string
 * }} Hasil enkripsi produk.
 */
export function encryptProductTag(algorithm, productData, rawKey, options = {}) {
  const keyValidation = validateKeyForMode(algorithm, rawKey);
  if (!keyValidation.valid) {
    return {
      ok: false,
      algorithm,
      reason: keyValidation.message
    };
  }

  const timestamp = Number.isFinite(options.timestamp) ? options.timestamp : Date.now();
  const structuredPayload = {
    p: String(productData?.name ?? ""),
    c: String(productData?.category ?? ""),
    sn: String(productData?.serial ?? ""),
    b: String(productData?.batch ?? ""),
    pr: String(productData?.price ?? ""),
    ts: timestamp
  };

  const prefix = PROTOCOL_PREFIXES[algorithm];

  switch (algorithm) {
    case CIPHER_MODES.CAESAR: {
      const jsonPlaintext = JSON.stringify(structuredPayload);
      const cipherPayload = encryptCaesar(jsonPlaintext, keyValidation.normalizedKey);
      return {
        ok: true,
        algorithm,
        prefix,
        payload: cipherPayload,
        code: prefix + cipherPayload,
        timestamp
      };
    }
    case CIPHER_MODES.VIGENERE: {
      const jsonPlaintext = JSON.stringify(structuredPayload);
      const cipherPayload = encryptVigenere(jsonPlaintext, keyValidation.normalizedKey);
      return {
        ok: true,
        algorithm,
        prefix,
        payload: cipherPayload,
        code: prefix + cipherPayload,
        timestamp
      };
    }
    case CIPHER_MODES.DYNAMIC_SUB: {
      const encrypted = encryptDynamicSub(structuredPayload, keyValidation.normalizedKey, {
        salt: options.salt,
        timestamp
      });
      return {
        ok: true,
        algorithm,
        prefix,
        payload: encrypted.ciphertext,
        code: prefix + encrypted.ciphertext,
        salt: encrypted.salt,
        timestamp: encrypted.timestamp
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
 * Mendekripsi dan memvalidasi format kode label tag produk.
 *
 * @param {string} rawCode Kode lengkap berprefix (`CSR::`, `VIG::`, atau `DYN::`).
 * @param {string|number} rawKey Kunci dekripsi.
 * @returns {{
 *   ok: boolean,
 *   status: string,
 *   algorithm?: string,
 *   prefix?: string,
 *   product?: { name: string, category: string, serial: string, batch: string, price: string },
 *   salt?: string,
 *   timestamp?: number,
 *   replayToken?: string,
 *   isClassical?: boolean,
 *   reason?: string
 * }} Hasil dekripsi terstandar.
 */
export function decryptProductTag(rawCode, rawKey) {
  const parsedTag = parseTagCode(rawCode);
  if (!parsedTag.ok) {
    return {
      ok: false,
      status: parsedTag.status,
      reason: parsedTag.reason
    };
  }

  const { algorithm, prefix, payload } = parsedTag;
  const keyValidation = validateKeyForMode(algorithm, rawKey);
  if (!keyValidation.valid) {
    return {
      ok: false,
      status: "INVALID_KEY",
      algorithm,
      prefix,
      reason: keyValidation.message
    };
  }

  if (algorithm === CIPHER_MODES.DYNAMIC_SUB) {
    const result = decryptDynamicSub(payload, keyValidation.normalizedKey);
    return {
      ...result,
      algorithm,
      prefix,
      isClassical: false
    };
  }

  const decryptedPlaintext =
    algorithm === CIPHER_MODES.CAESAR
      ? decryptCaesar(payload, keyValidation.normalizedKey)
      : decryptVigenere(payload, keyValidation.normalizedKey);

  return parseClassicalProductJson(decryptedPlaintext, algorithm, prefix);
}

function parseClassicalProductJson(rawPlaintext, algorithm, prefix) {
  try {
    const parsed = JSON.parse(rawPlaintext);
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof parsed.p !== "string" ||
      typeof parsed.c !== "string" ||
      typeof parsed.sn !== "string" ||
      typeof parsed.b !== "string" ||
      typeof parsed.pr !== "string" ||
      typeof parsed.ts !== "number" ||
      !Number.isFinite(parsed.ts)
    ) {
      return {
        ok: false,
        status: "INVALID_KEY",
        algorithm,
        prefix,
        isClassical: true,
        reason: "Dekripsi mode klasik tidak menghasilkan struktur produk valid (kunci salah atau data diubah)."
      };
    }

    return {
      ok: true,
      status: "AUTHENTIC",
      algorithm,
      prefix,
      isClassical: true,
      timestamp: parsed.ts,
      product: {
        name: parsed.p,
        category: parsed.c,
        serial: parsed.sn,
        batch: parsed.b,
        price: parsed.pr
      }
    };
  } catch {
    return {
      ok: false,
      status: "INVALID_KEY",
      algorithm,
      prefix,
      isClassical: true,
      reason: "Dekripsi mode klasik gagal membentuk JSON produk valid (kunci salah atau struktur rusak)."
    };
  }
}
