/**
 * @fileoverview Pembanding 2: Vigenere Cipher standar (alfabet A-Z, mod 26, case-preserving).
 * Huruf besar/kecil dipertahankan agar struktur JSON pulih akurat saat dekripsi,
 * sementara angka, spasi, dan simbol dibiarkan passthrough untuk menampakkan Format Leakage.
 */

import { safeMod } from "./charset.js";

const ALPHABET_SIZE = 26;
const UPPER_A_CODE = 65;
const UPPER_Z_CODE = 90;
const LOWER_A_CODE = 97;
const LOWER_Z_CODE = 122;

/**
 * Memvalidasi kunci Vigenere (wajib hanya berisi huruf alfabet A-Z, minimal 1 huruf).
 *
 * @param {string} rawKey Kata kunci teks dari pengguna.
 * @returns {{ valid: boolean, normalizedKey: string|null, message: string }} Hasil validasi.
 */
export function validateVigenereKey(rawKey) {
  const trimmed = String(rawKey ?? "").trim();
  if (trimmed.length === 0) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Vigenere wajib diisi (minimal 1 huruf A-Z)."
    };
  }

  if (!/^[A-Za-z]+$/.test(trimmed)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Vigenere hanya boleh berisi huruf A-Z (minimal 1 huruf)."
    };
  }

  const normalized = trimmed.toUpperCase();
  return {
    valid: true,
    normalizedKey: normalized,
    message: `Kunci valid (${normalized.length} huruf A-Z).`
  };
}

/**
 * Mengenkripsi plaintext dengan Vigenere Cipher standar (case-preserving A-Z / a-z).
 * Rumus: C_i = (P_i + K_{j mod m}) mod 26
 * Karakter non-alfabet dibiarkan passthrough dan tidak memajukan indeks kunci j.
 *
 * @param {string} plaintext Teks asli.
 * @param {string} key Kata kunci alfabet A-Z.
 * @returns {string} Ciphertext Vigenere mod 26.
 */
export function encryptVigenere(plaintext, key) {
  return transformVigenere(String(plaintext ?? ""), key, 1);
}

/**
 * Mendekripsi ciphertext dengan Vigenere Cipher standar (case-preserving A-Z / a-z).
 * Rumus: P_i = ((C_i - K_{j mod m}) mod 26 + 26) mod 26
 * Karakter non-alfabet dibiarkan passthrough dan tidak memajukan indeks kunci j.
 *
 * @param {string} ciphertext Teks tersandi Vigenere.
 * @param {string} key Kata kunci alfabet A-Z.
 * @returns {string} Plaintext hasil pemulihan.
 */
export function decryptVigenere(ciphertext, key) {
  return transformVigenere(String(ciphertext ?? ""), key, -1);
}

function transformVigenere(text, rawKey, direction) {
  const normalizedKey = String(rawKey ?? "").trim().toUpperCase();
  if (!/^[A-Z]+$/.test(normalizedKey)) {
    throw new Error("Kunci Vigenere tidak valid; wajib minimal 1 huruf A-Z.");
  }

  let output = "";
  let keyCursor = 0;

  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    const isUpper = code >= UPPER_A_CODE && code <= UPPER_Z_CODE;
    const isLower = code >= LOWER_A_CODE && code <= LOWER_Z_CODE;

    if (!isUpper && !isLower) {
      output += text[index];
      continue;
    }

    const baseCode = isUpper ? UPPER_A_CODE : LOWER_A_CODE;
    const plainOffset = code - baseCode;
    const keyOffset = normalizedKey.charCodeAt(keyCursor % normalizedKey.length) - UPPER_A_CODE;
    const shifted = safeMod(plainOffset + direction * keyOffset, ALPHABET_SIZE);

    output += String.fromCharCode(baseCode + shifted);
    keyCursor += 1;
  }

  return output;
}
