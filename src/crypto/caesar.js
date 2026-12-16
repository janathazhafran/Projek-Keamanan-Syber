/**
 * @fileoverview Pembanding 1: Caesar Cipher klasik (alfabet A-Z, mod 26).
 * Karakter non-alfabet (angka, spasi, simbol) dibiarkan passthrough untuk
 * mendemonstrasikan celah Format Leakage pada Sniffer.
 */

import { safeMod } from "./charset.js";

const ALPHABET_SIZE = 26;
const UPPER_A_CODE = 65;
const UPPER_Z_CODE = 90;
const LOWER_A_CODE = 97;
const LOWER_Z_CODE = 122;

/**
 * Memvalidasi kunci Caesar Cipher (harus bilangan bulat dan bukan kelipatan 26).
 *
 * @param {string|number} rawKey Input kunci geseran dari pengguna.
 * @returns {{ valid: boolean, normalizedKey: number|null, message: string }} Hasil validasi.
 */
export function validateCaesarKey(rawKey) {
  const trimmed = String(rawKey ?? "").trim();
  if (trimmed.length === 0) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Caesar wajib diisi dengan bilangan bulat."
    };
  }

  if (!/^-?\d+$/.test(trimmed)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Caesar harus berupa bilangan bulat (contoh: 3, 7, -5)."
    };
  }

  const parsedShift = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsedShift)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Nilai geseran Caesar melebihi batas integer aman."
    };
  }

  if (safeMod(parsedShift, ALPHABET_SIZE) === 0) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Geseran kelipatan 26 (mod 26 === 0) menghasilkan teks identitas tanpa enkripsi."
    };
  }

  return {
    valid: true,
    normalizedKey: parsedShift,
    message: `Kunci valid (geseran efektif: ${safeMod(parsedShift, ALPHABET_SIZE)} mod 26).`
  };
}

/**
 * Mengenkripsi plaintext dengan Caesar Cipher klasik pada alfabet A-Z.
 * Rumus: C_i = (P_i + K) mod 26
 * Karakter non-alfabet dilewatkan apa adanya (passthrough).
 *
 * @param {string} plaintext Pesan asli yang akan dienkripsi.
 * @param {number} shift Nilai geseran integer K.
 * @returns {string} Ciphertext hasil substitusi geser mod 26.
 */
export function encryptCaesar(plaintext, shift) {
  return shiftAlphabetText(String(plaintext ?? ""), shift);
}

/**
 * Mendekripsi ciphertext Caesar Cipher klasik pada alfabet A-Z.
 * Rumus: P_i = ((C_i - K) mod 26 + 26) mod 26
 * Karakter non-alfabet dilewatkan apa adanya (passthrough).
 *
 * @param {string} ciphertext Teks terenkripsi Caesar.
 * @param {number} shift Nilai geseran integer K yang digunakan saat enkripsi.
 * @returns {string} Plaintext hasil pemulihan.
 */
export function decryptCaesar(ciphertext, shift) {
  return shiftAlphabetText(String(ciphertext ?? ""), -shift);
}

function shiftAlphabetText(text, shiftOffset) {
  const normalizedShift = safeMod(Math.trunc(shiftOffset), ALPHABET_SIZE);
  let output = "";

  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);

    if (code >= UPPER_A_CODE && code <= UPPER_Z_CODE) {
      const shifted = safeMod(code - UPPER_A_CODE + normalizedShift, ALPHABET_SIZE);
      output += String.fromCharCode(UPPER_A_CODE + shifted);
    } else if (code >= LOWER_A_CODE && code <= LOWER_Z_CODE) {
      const shifted = safeMod(code - LOWER_A_CODE + normalizedShift, ALPHABET_SIZE);
      output += String.fromCharCode(LOWER_A_CODE + shifted);
    } else {
      output += text[index];
    }
  }

  return output;
}
