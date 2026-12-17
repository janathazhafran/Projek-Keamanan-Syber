/**
 * @fileoverview Tabel 94 karakter printable ASCII non-spasi (kode 33 '!' sampai 126 '~')
 * beserta utilitas konversi indeks, modulo aman, dan encoding/decoding ASCII-safe lossless.
 * Murni logika tanpa ketergantungan DOM/browser.
 */

export const PRINTABLE_ASCII_START = 33;
export const PRINTABLE_ASCII_END = 126;
export const CHARSET_SIZE = 94;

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
 * Memeriksa apakah karakter tunggal berada dalam tabel ASCII-94 non-spasi (33–126).
 *
 * @param {string} char Karakter tunggal yang diperiksa.
 * @returns {boolean} True jika tepat 1 unit karakter pada rentang kode 33–126.
 */
export function isPrintableAsciiChar(char) {
  if (typeof char !== "string" || char.length !== 1) {
    return false;
  }
  const code = char.charCodeAt(0);
  return code >= PRINTABLE_ASCII_START && code <= PRINTABLE_ASCII_END;
}

/**
 * Memeriksa apakah seluruh karakter string berada dalam tabel ASCII-94 non-spasi (33–126).
 *
 * @param {string} text String yang diperiksa.
 * @returns {boolean} True jika seluruh karakter berada dalam rentang 33–126 tanpa spasi.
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
 * Mengonversi karakter printable ASCII non-spasi (33–126) menjadi indeks [0..93].
 * Rumus: idx(ch) = ch.charCodeAt(0) - 33
 *
 * @param {string} char Karakter tunggal dalam rentang ASCII 33–126.
 * @returns {number} Indeks karakter pada rentang 0..93.
 */
export function charToIndex(char) {
  if (!isPrintableAsciiChar(char)) {
    throw new RangeError("Karakter berada di luar rentang ASCII-94 non-spasi (33–126).");
  }
  return char.charCodeAt(0) - PRINTABLE_ASCII_START;
}

/**
 * Mengonversi indeks [0..93] menjadi karakter printable ASCII non-spasi (33–126).
 * Rumus: chr(i) = String.fromCharCode(safeMod(i, 94) + 33)
 *
 * @param {number} index Indeks karakter.
 * @returns {string} Karakter tunggal ASCII-94 non-spasi.
 */
export function indexToChar(index) {
  const normalized = safeMod(Math.trunc(index), CHARSET_SIZE);
  return String.fromCharCode(normalized + PRINTABLE_ASCII_START);
}

/**
 * Mengubah teks sembarang (termasuk spasi, newline, emoji, atau Unicode) menjadi string
 * ASCII-94 non-spasi (33–126) secara lossless.
 * Menjadikan '%' -> '%25', spasi ' ' -> '%20', '\n' -> '%0A', dan UTF-8 non-ASCII -> '%XX'.
 *
 * @param {string} rawText Teks asli.
 * @returns {string} String padat bebas spasi dalam rentang kode 33–126.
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
 * Mengembalikan teks hasil `encodeAsciiSafe` ke bentuk spasi/newline/Unicode aslinya
 * dalam satu lintasan kiri-ke-kanan tanpa double-decoding.
 *
 * @param {string} encodedText Teks ASCII-94 hasil dekripsi.
 * @returns {string} Teks asli yang telah dipulihkan secara lossless.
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
