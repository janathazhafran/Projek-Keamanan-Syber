/**
 * @fileoverview Algoritma Utama VeriSeal: Dynamic Salted Autokey Substitution (mod 94).
 * Menggunakan 94 printable ASCII non-spasi (kode 33–126) agar seluruh kode tag produk
 * padat tanpa spasi dan kebal terhadap pemotongan `.trim()` saat copy-paste manual.
 * Struktur ciphertext murni 3 bagian: encSalt (4) + encHeader ("AUTH", 4) + encBody (JSON).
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
 * Memvalidasi Brand Master Key untuk Dynamic-Sub (mod 94).
 * Wajib minimal 3 karakter printable ASCII non-spasi (kode 33–126).
 *
 * @param {string} rawKey Kunci brand dari input admin atau verifier.
 * @returns {{ valid: boolean, normalizedKey: string|null, message: string }} Hasil validasi.
 */
export function validateDynamicSubKey(rawKey) {
  const key = String(rawKey ?? "");
  if (key.length === 0) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Brand Master Key wajib diisi (min. 3 karakter printable ASCII non-spasi)."
    };
  }

  if (/\s/.test(key)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Brand Master Key tidak boleh mengandung spasi (wajib kode ASCII 33–126)."
    };
  }

  if (key.length < MIN_KEY_LENGTH) {
    return {
      valid: false,
      normalizedKey: null,
      message: `Brand Master Key minimal ${MIN_KEY_LENGTH} karakter.`
    };
  }

  if (!isPrintableAsciiString(key)) {
    return {
      valid: false,
      normalizedKey: null,
      message: "Brand Master Key hanya boleh berisi karakter ASCII non-spasi (kode 33–126)."
    };
  }

  return {
    valid: true,
    normalizedKey: key,
    message: `Kunci valid (${key.length} karakter ASCII-94 non-spasi).`
  };
}

/**
 * Menghitung bobot geseran substitusi murni dari seluruh posisi karakter & panjang kunci
 * agar perubahan 1 huruf di posisi mana pun memengaruhi validasi header "AUTH".
 * Rumus: keyFold(j) = (L * (j + 1) + sum_{k=0..L-1}((idx(key[k]) + 1) * (k + j + 1))) mod 94
 *
 * @param {string} masterKey Kunci brand ASCII-94 non-spasi.
 * @param {number} positionJ Indeks posisi header (0..3).
 * @returns {number} Nilai geseran dalam rentang [0..93].
 */
export function computeKeyFold(masterKey, positionJ) {
  let weightedSum = masterKey.length * (positionJ + 1);
  for (let k = 0; k < masterKey.length; k += 1) {
    weightedSum += (charToIndex(masterKey[k]) + 1) * (k + positionJ + 1);
  }
  return safeMod(weightedSum, CHARSET_SIZE);
}

/**
 * Mengenkripsi objek payload produk dengan Dynamic Salted Autokey Substitution (mod 94).
 * Rumus inti:
 * - encSalt[j] = chr((idx(S_j) + idx(masterKey[j % L])) mod 94)
 * - R0 = (idx(S_0) + idx(S_1) + idx(S_2) + idx(S_3)) mod 94
 * - encHeader[j] = chr((idx("AUTH"[j]) + idx(effectiveKey[j % m]) + R0 + keyFold(j)) mod 94)
 * - Body: C_i = (P_i + K_i + R) mod 94, lalu R_next = (4 * R + P_i + i + 1) mod 94
 *   Catatan matematis: Karena 94 = 2 * 47 genap, koefisien 4 * R menghasilkan faktor
 *   propagasi galat 3^k mod 94 dengan gcd(3, 94) = 1 sehingga tidak ada satu pun
 *   mutasi delta in [1..93] (termasuk delta = 47) yang dapat mengalami self-cancellation.
 *
 * @param {{ p: string, c: string, sn: string, b: string, pr: string, ts?: number }} productPayload Data produk.
 * @param {string} masterKey Kunci utama minimal 3 karakter ASCII-94 non-spasi.
 * @param {{ salt?: string, timestamp?: number }} [options] Opsi deterministik untuk pengujian.
 * @returns {{ ok: boolean, ciphertext: string, salt: string, timestamp: number }} Payload terenkripsi tanpa prefix.
 */
export function encryptDynamicSub(productPayload, masterKey, options = {}) {
  const validation = validateDynamicSubKey(masterKey);
  if (!validation.valid) {
    throw new Error(validation.message);
  }

  const normalizedKey = validation.normalizedKey;
  const timestamp = Number.isFinite(options.timestamp)
    ? options.timestamp
    : Number.isFinite(productPayload?.ts)
      ? productPayload.ts
      : Date.now();

  const rawJson = JSON.stringify({
    p: String(productPayload?.p ?? ""),
    c: String(productPayload?.c ?? ""),
    sn: String(productPayload?.sn ?? ""),
    b: String(productPayload?.b ?? ""),
    pr: String(productPayload?.pr ?? ""),
    ts: timestamp,
    tag: "VERIFIED"
  });

  const safeBody = encodeAsciiSafe(rawJson);
  const salt = resolveSalt(options.salt);
  const encSalt = encryptSaltHeader(salt, normalizedKey);
  const effectiveKey = normalizedKey + salt;
  const initialStateR0 = computeInitialState(salt);
  const encHeader = encryptAuthHeader(normalizedKey, effectiveKey, initialStateR0);
  const encBody = encryptRollingBody(safeBody, effectiveKey, initialStateR0);

  return {
    ok: true,
    ciphertext: encSalt + encHeader + encBody,
    salt,
    timestamp
  };
}

/**
 * Mendekripsi payload Dynamic Salted Autokey Substitution (mod 94) dan memisahkan
 * INVALID_KEY (header "AUTH" gagal) dari TAMPERED_CODE (JSON body/tag rusak).
 * Rumus dekripsi body:
 * - P_i = safeMod(C_i - K_i - R, 94), lalu R_next = (4 * R + P_i + i + 1) mod 94
 *
 * @param {string} ciphertext Payload 3 bagian (tanpa prefix `DYN::`).
 * @param {string} masterKey Kunci verifier/brand.
 * @returns {{
 *   ok: boolean,
 *   status: string,
 *   product?: { name: string, category: string, serial: string, batch: string, price: string },
 *   salt?: string,
 *   timestamp?: number,
 *   replayToken?: string,
 *   reason?: string
 * }} Hasil dekripsi beserta status verifikasi.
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
      status: "TAMPERED_CODE",
      reason: `Panjang payload (${String(ciphertext ?? "").length}) kurang dari batas minimum ${MIN_CIPHERTEXT_LENGTH} karakter.`
    };
  }

  if (!isPrintableAsciiString(ciphertext)) {
    return {
      ok: false,
      status: "TAMPERED_CODE",
      reason: "Kode DYN mengandung spasi atau karakter di luar rentang ASCII-94 (33–126)."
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
      reason: 'Header validasi "AUTH" tidak cocok dengan Brand Master Key yang digunakan.'
    };
  }

  const decryptedSafeBody = decryptRollingBody(encBody, effectiveKey, initialStateR0);
  const parsedBody = parseVerifiedProductPayload(decodeAsciiSafe(decryptedSafeBody));

  if (!parsedBody.ok) {
    return {
      ok: false,
      status: "TAMPERED_CODE",
      reason: parsedBody.reason
    };
  }

  const { payload } = parsedBody;
  return {
    ok: true,
    status: "AUTHENTIC",
    product: {
      name: payload.p,
      category: payload.c,
      serial: payload.sn,
      batch: payload.b,
      price: payload.pr
    },
    salt,
    timestamp: payload.ts,
    replayToken: `${salt}:${payload.ts}`
  };
}

function resolveSalt(explicitSalt) {
  if (typeof explicitSalt === "string") {
    if (explicitSalt.length !== SALT_LENGTH || !isPrintableAsciiString(explicitSalt)) {
      throw new Error("Salt manual harus berupa 4 karakter ASCII-94 non-spasi.");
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

function encryptRollingBody(safeBody, effectiveKey, initialStateR0) {
  let rollingState = initialStateR0;
  let encBody = "";

  for (let i = 0; i < safeBody.length; i += 1) {
    const plainIndex = charToIndex(safeBody[i]);
    const keyIndex = charToIndex(effectiveKey[i % effectiveKey.length]);
    const cipherIndex = safeMod(plainIndex + keyIndex + rollingState, CHARSET_SIZE);

    encBody += indexToChar(cipherIndex);
    // Koefisien 4*R pada mod 94 menghasilkan perambatan 3^k mod 94 (gcd(3,94)=1)
    // agar mutasi delta in [1..93] termasuk delta=47 tidak pernah mengalami self-cancellation.
    rollingState = safeMod(4 * rollingState + plainIndex + i + 1, CHARSET_SIZE);
  }

  return encBody;
}

function decryptRollingBody(encBody, effectiveKey, initialStateR0) {
  let rollingState = initialStateR0;
  let plainSafeBody = "";

  for (let i = 0; i < encBody.length; i += 1) {
    const cipherIndex = charToIndex(encBody[i]);
    const keyIndex = charToIndex(effectiveKey[i % effectiveKey.length]);
    const plainIndex = safeMod(cipherIndex - keyIndex - rollingState, CHARSET_SIZE);

    plainSafeBody += indexToChar(plainIndex);
    rollingState = safeMod(4 * rollingState + plainIndex + i + 1, CHARSET_SIZE);
  }

  return plainSafeBody;
}

function parseVerifiedProductPayload(rawJson) {
  try {
    const parsed = JSON.parse(rawJson);
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof parsed.p !== "string" ||
      typeof parsed.c !== "string" ||
      typeof parsed.sn !== "string" ||
      typeof parsed.b !== "string" ||
      typeof parsed.pr !== "string" ||
      typeof parsed.ts !== "number" ||
      !Number.isFinite(parsed.ts) ||
      parsed.tag !== "VERIFIED"
    ) {
      return {
        ok: false,
        reason: "Payload JSON produk atau tag integritas VERIFIED gagal akibat perubahan isi kode."
      };
    }

    return { ok: true, payload: parsed };
  } catch {
    return {
      ok: false,
      reason: "Dekripsi body gagal membentuk JSON valid akibat efek berantai rolling autokey."
    };
  }
}
