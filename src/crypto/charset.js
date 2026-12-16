/**
 * @fileoverview Tabel 95 karakter printable ASCII (kode 32–126) beserta
 * utilitas konversi indeks, modulo aman, dan encoding/decoding ASCII-safe lossless.
 * Murni logika tanpa ketergantungan DOM/browser.
 */

export const PRINTABLE_ASCII_START = 32;
export const PRINTABLE_ASCII_END = 126;
export const CHARSET_SIZE = 95;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

/**
 * Menghitung modulo positif untuk mencegah hasil negatif pada operator `%` JavaScript.
 * Rumus: safeMod(n, m) = ((n % m) + m) % m
 *
 * @param {number} value Nilai bilangan bulat yang akan dimodulo.
 * @param {number} modulus Nilai pembagi positif (m > 0).
 * @returns {number} Sisa pembagian dalam rentang [0, modulus - 1].
 */
export function safeMod(value, modulus) {
  if (!Number.isInteger(modulus) || modulus <= 0) {
    throw new RangeError("Modulus harus berupa bilangan bulat positif.");
  }
  return ((value % modulus) + modulus) % modulus;
}

/**
 * Memeriksa apakah sebuah string tunggal adalah karakter printable ASCII (32–126).
 *
 * @param {string} char Karakter tunggal yang diperiksa.
 * @returns {boolean} True jika tepat 1 unit karakter pada rentang kode 32–126.
 */
export function isPrintableAsciiChar(char) {
  if (typeof char !== "string" || char.length !== 1) {
    return false;
  }
  const code = char.charCodeAt(0);
  return code >= PRINTABLE_ASCII_START && code <= PRINTABLE_ASCII_END;
}

/**
 * Memeriksa apakah seluruh karakter dalam string berada pada rentang printable ASCII (32–126).
 *
 * @param {string} text String yang diperiksa.
 * @returns {boolean} True jika seluruh karakter berada dalam tabel ASCII-95.
 */
export function isPrintableAsciiString(text) {
  if (typeof text !== "string") {
    return false;
  }
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code < PRINTABLE_ASCII_START || code > PRINTABLE_ASCII_END) {
      return false;
    }
  }
  return true;
}

/**
 * Mengonversi karakter printable ASCII (32–126) menjadi indeks [0..94].
 * Rumus: idx(ch) = ch.charCodeAt(0) - 32
 *
 * @param {string} char Karakter tunggal dalam rentang ASCII 32–126.
 * @returns {number} Indeks karakter pada rentang 0..94.
 */
export function charToIndex(char) {
  if (!isPrintableAsciiChar(char)) {
    throw new RangeError("Karakter berada di luar rentang printable ASCII (32–126).");
  }
  return char.charCodeAt(0) - PRINTABLE_ASCII_START;
}

/**
 * Mengonversi indeks [0..94] menjadi karakter printable ASCII (32–126).
 * Rumus: chr(i) = String.fromCharCode(safeMod(i, 95) + 32)
 *
 * @param {number} index Indeks karakter.
 * @returns {string} Karakter tunggal printable ASCII.
 */
export function indexToChar(index) {
  const normalized = safeMod(Math.trunc(index), CHARSET_SIZE);
  return String.fromCharCode(normalized + PRINTABLE_ASCII_START);
}

/**
 * Mengubah teks sembarang (termasuk newline, emoji, atau Unicode) menjadi string
 * printable ASCII (32–126) secara lossless menggunakan percent-encoding UTF-8
 * hanya untuk karakter di luar rentang 32–126 serta karakter literal `%`.
 *
 * @param {string} rawText Teks asli yang mungkin berisi karakter non-ASCII-95.
 * @returns {string} Representasi printable ASCII-95 yang aman dienkripsi.
 */
export function encodeAsciiSafe(rawText) {
  const source = String(rawText ?? "");
  let result = "";

  for (const symbol of source) {
    if (symbol === "%") {
      result += "%25";
      continue;
    }

    const codePoint = symbol.codePointAt(0);
    if (
      symbol.length === 1 &&
      codePoint !== undefined &&
      codePoint >= PRINTABLE_ASCII_START &&
      codePoint <= PRINTABLE_ASCII_END
    ) {
      result += symbol;
      continue;
    }

    const utf8Bytes = textEncoder.encode(symbol);
    for (const byte of utf8Bytes) {
      result += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }

  return result;
}

/**
 * Mengembalikan teks hasil `encodeAsciiSafe` ke bentuk Unicode/newline aslinya.
 * Menangani urutan `%XX` secara satu lintasan kiri-ke-kanan tanpa double-decoding.
 *
 * @param {string} encodedText Teks printable ASCII hasil dekripsi.
 * @returns {string} Teks asli yang sudah dipulihkan.
 */
export function decodeAsciiSafe(encodedText) {
  const source = String(encodedText ?? "");
  let result = "";
  let index = 0;

  while (index < source.length) {
    if (isHexEscapeAt(source, index)) {
      const byteList = [];
      while (isHexEscapeAt(source, index)) {
        byteList.push(Number.parseInt(source.slice(index + 1, index + 3), 16));
        index += 3;
      }
      result += textDecoder.decode(Uint8Array.from(byteList));
    } else {
      result += source[index];
      index += 1;
    }
  }

  return result;
}

function isHexEscapeAt(text, index) {
  if (text[index] !== "%" || index + 2 >= text.length) {
    return false;
  }
  return isHexDigit(text[index + 1]) && isHexDigit(text[index + 2]);
}

function isHexDigit(char) {
  const code = char.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}
