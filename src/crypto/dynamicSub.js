/**
 * @fileoverview Algoritma Utama: Dynamic Salted Autokey Substitution (mod 95).
 * Murni aritmetika substitusi modular pada 95 printable ASCII (tanpa hash/HMAC).
 * Struktur ciphertext 3 bagian: encSalt (4) + encHeader ("AUTH", 4) + encBody (JSON).
 */

import {
  CHARSET_SIZE,
  charToIndex,
  decodeAsciiSafe,
  encodeAsciiSafe,
  indexToChar,
  isPrintableAsciiString,
  safeMod
} from "./charset.js";

const SALT_LENGTH = 4;
const HEADER_TOKEN = "AUTH";
const HEADER_LENGTH = 4;
const MIN_CIPHERTEXT_LENGTH = SALT_LENGTH + HEADER_LENGTH + 1;
const MIN_KEY_LENGTH = 3;

/**
 * Memvalidasi kunci utama Dynamic Salted Autokey Substitution.
 * Syarat: minimal 3 karakter printable ASCII (32–126) dan tidak hanya spasi.
 *
 * @param {string} rawKey Kunci utama dari input pengguna/bot.
 * @returns {{ valid: boolean, normalizedKey: string|null, message: string }} Hasil validasi.
 */
export function validateDynamicSubKey(rawKey) {
  const key = String(rawKey ?? "");
  if (key.length === 0 || key.trim().length === 0) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Dynamic-Sub wajib diisi (minimal 3 karakter printable ASCII)."
    };
  }

  if (key.length < MIN_KEY_LENGTH) {
    return {
      valid: false,
      normalizedKey: null,
      message: `Kunci Dynamic-Sub minimal ${MIN_KEY_LENGTH} karakter.`
    };
  }

  if (!isPrintableAsciiString(key)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Kunci Dynamic-Sub hanya boleh berisi karakter printable ASCII (32–126)."
    };
  }

  return {
    valid: true,
    normalizedKey: key,
    message: `Kunci valid (${key.length} karakter ASCII-95).`
  };
}

/**
 * Menghitung bobot geseran substitusi murni dari seluruh posisi karakter & panjang kunci
 * agar perubahan 1 huruf di indeks mana pun memengaruhi validasi header "AUTH".
 * Rumus: keyFold(j) = (L * (j + 1) + sum_{k=0..L-1}((idx(key[k]) + 1) * (k + j + 1))) mod 95
 *
 * @param {string} masterKey Kunci utama ASCII-95.
 * @param {number} positionJ Posisi karakter header (0..3).
 * @returns {number} Nilai geseran dalam rentang [0..94].
 */
export function computeKeyFold(masterKey, positionJ) {
  let weightedSum = masterKey.length * (positionJ + 1);
  for (let k = 0; k < masterKey.length; k += 1) {
    weightedSum += (charToIndex(masterKey[k]) + 1) * (k + positionJ + 1);
  }
  return safeMod(weightedSum, CHARSET_SIZE);
}

/**
 * Mengenkripsi pesan dengan Dynamic Salted Autokey Substitution (mod 95).
 * Rumus inti:
 * - encSalt[j] = chr((idx(S_j) + idx(masterKey[j % keyLen])) mod 95), j = 0..3
 * - R0 = (idx(S_0) + idx(S_1) + idx(S_2) + idx(S_3)) mod 95
 * - encHeader[j] = chr((idx("AUTH"[j]) + idx(effectiveKey[j % m]) + R0 + keyFold(j)) mod 95)
 * - Body: C_i = (P_i + K_i + R) mod 95, dengan R_next = (3 * R + P_i + i + 1) mod 95
 *
 * @param {string} plaintext Pesan asli (mendukung newline dan Unicode).
 * @param {string} masterKey Kunci utama minimal 3 karakter printable ASCII.
 * @param {{ salt?: string, timestamp?: number }} [options] Opsi deterministik untuk pengujian.
 * @returns {{ ok: boolean, ciphertext: string, salt: string, timestamp: number }} Hasil enkripsi.
 */
export function encryptDynamicSub(plaintext, masterKey, options = {}) {
  const validation = validateDynamicSubKey(masterKey);
  if (!validation.valid) {
    throw new Error(validation.message);
  }

  const normalizedKey = validation.normalizedKey;
  const safeMessage = encodeAsciiSafe(plaintext);
  const timestamp = Number.isFinite(options.timestamp) ? options.timestamp : Date.now();
  const bodyJson = JSON.stringify({
    msg: safeMessage,
    ts: timestamp,
    tag: "VERIFIED"
  });

  const salt = resolveSalt(options.salt);
  const encSalt = encryptSaltHeader(salt, normalizedKey);
  const effectiveKey = normalizedKey + salt;
  const initialStateR0 = computeInitialState(salt);
  const encHeader = encryptAuthHeader(normalizedKey, effectiveKey, initialStateR0);
  const encBody = encryptRollingBody(bodyJson, effectiveKey, initialStateR0);

  return {
    ok: true,
    ciphertext: encSalt + encHeader + encBody,
    salt,
    timestamp
  };
}

/**
 * Mendekripsi ciphertext Dynamic Salted Autokey Substitution dan memisahkan kegagalan
 * INVALID_KEY (header "AUTH" gagal) dari TAMPERED_PACKET (JSON body/tag rusak).
 * Rumus dekripsi body:
 * - P_i = safeMod(C_i - K_i - R, 95), dengan R_next = (3 * R + P_i + i + 1) mod 95
 *
 * @param {string} ciphertext Paket 3 bagian hasil enkripsi Dynamic-Sub.
 * @param {string} masterKey Kunci dekripsi.
 * @returns {{
 *   ok: boolean,
 *   status: string,
 *   plaintext?: string,
 *   salt?: string,
 *   timestamp?: number,
 *   replayToken?: string,
 *   reason?: string
 * }} Hasil dekripsi dan status autentikasi header/body.
 */
export function decryptDynamicSub(ciphertext, masterKey) {
  const validation = validateDynamicSubKey(masterKey);
  if (!validation.valid) {
    return {
      ok: false,
      status: "INVALID_KEY",
      reason: validation.message
    };
  }

  if (typeof ciphertext !== "string" || ciphertext.length < MIN_CIPHERTEXT_LENGTH) {
    return {
      ok: false,
      status: "TAMPERED_PACKET",
      reason: `Panjang paket ciphertext (${String(ciphertext ?? "").length}) kurang dari batas minimum ${MIN_CIPHERTEXT_LENGTH} karakter.`
    };
  }

  if (!isPrintableAsciiString(ciphertext)) {
    return {
      ok: false,
      status: "TAMPERED_PACKET",
      reason: "Ciphertext mengandung karakter di luar rentang ASCII-95."
    };
  }

  const normalizedKey = validation.normalizedKey;
  const encSalt = ciphertext.slice(0, SALT_LENGTH);
  const encHeader = ciphertext.slice(SALT_LENGTH, SALT_LENGTH + HEADER_LENGTH);
  const encBody = ciphertext.slice(SALT_LENGTH + HEADER_LENGTH);

  const salt = decryptSaltHeader(encSalt, normalizedKey);
  const effectiveKey = normalizedKey + salt;
  const initialStateR0 = computeInitialState(salt);
  const recoveredHeader = decryptAuthHeader(encHeader, normalizedKey, effectiveKey, initialStateR0);

  if (recoveredHeader !== HEADER_TOKEN) {
    return {
      ok: false,
      status: "INVALID_KEY",
      reason: 'Header validasi "AUTH" tidak cocok dengan kunci yang diberikan.'
    };
  }

  const decryptedJson = decryptRollingBody(encBody, effectiveKey, initialStateR0);
  const parsedBody = parseVerifiedPayload(decryptedJson);

  if (!parsedBody.ok) {
    return {
      ok: false,
      status: "TAMPERED_PACKET",
      reason: parsedBody.reason
    };
  }

  return {
    ok: true,
    status: "DECRYPTED",
    plaintext: decodeAsciiSafe(parsedBody.payload.msg),
    salt,
    timestamp: parsedBody.payload.ts,
    replayToken: `${salt}:${parsedBody.payload.ts}`
  };
}

function resolveSalt(explicitSalt) {
  if (typeof explicitSalt === "string") {
    if (explicitSalt.length !== SALT_LENGTH || !isPrintableAsciiString(explicitSalt)) {
      throw new Error("Salt manual harus berupa 4 karakter printable ASCII.");
    }
    return explicitSalt;
  }

  let generated = "";
  for (let j = 0; j < SALT_LENGTH; j += 1) {
    const randomIndex = Math.floor(Math.random() * CHARSET_SIZE);
    generated += indexToChar(randomIndex);
  }
  return generated;
}

function computeInitialState(salt) {
  let sum = 0;
  for (let j = 0; j < SALT_LENGTH; j += 1) {
    sum += charToIndex(salt[j]);
  }
  return safeMod(sum, CHARSET_SIZE);
}

function encryptSaltHeader(salt, masterKey) {
  let encSalt = "";
  for (let j = 0; j < SALT_LENGTH; j += 1) {
    const shifted = charToIndex(salt[j]) + charToIndex(masterKey[j % masterKey.length]);
    encSalt += indexToChar(safeMod(shifted, CHARSET_SIZE));
  }
  return encSalt;
}

function decryptSaltHeader(encSalt, masterKey) {
  let salt = "";
  for (let j = 0; j < SALT_LENGTH; j += 1) {
    const recovered = charToIndex(encSalt[j]) - charToIndex(masterKey[j % masterKey.length]);
    salt += indexToChar(safeMod(recovered, CHARSET_SIZE));
  }
  return salt;
}

function encryptAuthHeader(masterKey, effectiveKey, initialStateR0) {
  let encHeader = "";
  for (let j = 0; j < HEADER_LENGTH; j += 1) {
    const plainIndex = charToIndex(HEADER_TOKEN[j]);
    const keyIndex = charToIndex(effectiveKey[j % effectiveKey.length]);
    const foldShift = computeKeyFold(masterKey, j);
    encHeader += indexToChar(safeMod(plainIndex + keyIndex + initialStateR0 + foldShift, CHARSET_SIZE));
  }
  return encHeader;
}

function decryptAuthHeader(encHeader, masterKey, effectiveKey, initialStateR0) {
  let header = "";
  for (let j = 0; j < HEADER_LENGTH; j += 1) {
    const cipherIndex = charToIndex(encHeader[j]);
    const keyIndex = charToIndex(effectiveKey[j % effectiveKey.length]);
    const foldShift = computeKeyFold(masterKey, j);
    header += indexToChar(safeMod(cipherIndex - keyIndex - initialStateR0 - foldShift, CHARSET_SIZE));
  }
  return header;
}

function encryptRollingBody(bodyJson, effectiveKey, initialStateR0) {
  let rollingState = initialStateR0;
  let encBody = "";

  for (let i = 0; i < bodyJson.length; i += 1) {
    const plainIndex = charToIndex(bodyJson[i]);
    const keyIndex = charToIndex(effectiveKey[i % effectiveKey.length]);
    const cipherIndex = safeMod(plainIndex + keyIndex + rollingState, CHARSET_SIZE);

    encBody += indexToChar(cipherIndex);
    // Koefisien 3 pada rollingState mencegah self-cancellation (+delta / -delta) pada i+2
    // sehingga modifikasi 1 karakter memicu kaskade 2^k mod 95 ke seluruh sisa paket.
    rollingState = safeMod(3 * rollingState + plainIndex + i + 1, CHARSET_SIZE);
  }

  return encBody;
}

function decryptRollingBody(encBody, effectiveKey, initialStateR0) {
  let rollingState = initialStateR0;
  let plainJson = "";

  for (let i = 0; i < encBody.length; i += 1) {
    const cipherIndex = charToIndex(encBody[i]);
    const keyIndex = charToIndex(effectiveKey[i % effectiveKey.length]);
    const plainIndex = safeMod(cipherIndex - keyIndex - rollingState, CHARSET_SIZE);

    plainJson += indexToChar(plainIndex);
    rollingState = safeMod(3 * rollingState + plainIndex + i + 1, CHARSET_SIZE);
  }

  return plainJson;
}

function parseVerifiedPayload(decryptedJson) {
  try {
    const parsed = JSON.parse(decryptedJson);
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof parsed.msg !== "string" ||
      typeof parsed.ts !== "number" ||
      !Number.isFinite(parsed.ts) ||
      parsed.tag !== "VERIFIED"
    ) {
      return {
        ok: false,
        reason: "Struktur payload JSON atau tag integritas VERIFIED tidak valid."
      };
    }

    return { ok: true, payload: parsed };
  } catch {
    return {
      ok: false,
      reason: "Dekripsi body gagal membentuk JSON valid akibat kerusakan berantai (efek autokey)."
    };
  }
}
