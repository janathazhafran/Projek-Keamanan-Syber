/**
 * @fileoverview Analisis kriptanalisis real-time: agregasi frekuensi karakter,
 * Shannon Entropy, Avalanche Effect %, dan deteksi kebocoran format (Format Leakage).
 * Murni perhitungan matematika tanpa ketergantungan DOM.
 */

import { CIPHER_MODES } from "../crypto/cipherFactory.js";

/**
 * Menghitung distribusi frekuensi karakter dan Shannon Entropy dari sekumpulan ciphertext.
 * Rumus Shannon Entropy: H(X) = -sum(p_i * log2(p_i))
 *
 * @param {string|string[]} inputTexts Satu ciphertext atau array ciphertext dari sniffer.
 * @returns {{
 *   totalChars: number,
 *   uniqueChars: number,
 *   entropyBits: number,
 *   maxReferenceBits: number,
 *   frequencies: Array<{ char: string, label: string, count: number, percentage: number }>,
 *   topChar: { char: string, label: string, count: number, percentage: number } | null
 * }} Ringkasan distribusi dan entropi aktual.
 */
export function analyzeCiphertextTraffic(inputTexts) {
  const list = Array.isArray(inputTexts) ? inputTexts : [inputTexts];
  const combined = list.filter((item) => typeof item === "string").join("");
  const totalChars = combined.length;

  if (totalChars === 0) {
    return {
      totalChars: 0,
      uniqueChars: 0,
      entropyBits: 0,
      maxReferenceBits: 0,
      frequencies: [],
      topChar: null
    };
  }

  const counts = new Map();
  for (let index = 0; index < totalChars; index += 1) {
    const ch = combined[index];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropyBits = 0;
  const frequencies = [];

  for (const [char, count] of counts.entries()) {
    const probability = count / totalChars;
    entropyBits -= probability * Math.log2(probability);
    frequencies.push({
      char,
      label: formatCharLabel(char),
      count,
      percentage: (count / totalChars) * 100
    });
  }

  frequencies.sort((left, right) => {
    if (right.count !== left.count) {
      return right.count - left.count;
    }
    return left.char.localeCompare(right.char);
  });

  const uniqueChars = frequencies.length;
  const maxReferenceBits = uniqueChars > 1 ? Math.log2(uniqueChars) : 0;

  return {
    totalChars,
    uniqueChars,
    entropyBits,
    maxReferenceBits,
    frequencies,
    topChar: frequencies[0] ?? null
  };
}

/**
 * Menghitung persentase perubahan posisi karakter (Avalanche Effect) antara dua
 * ciphertext berurutan pada panjang maksimum kedua string.
 *
 * @param {string|null|undefined} previousCiphertext Ciphertext sebelumnya.
 * @param {string|null|undefined} currentCiphertext Ciphertext terbaru.
 * @returns {{
 *   comparable: boolean,
 *   percentage: number|null,
 *   changedChars: number,
 *   maxLength: number
 * }} Hasil perhitungan perubahan aktual.
 */
export function calculateAvalancheRate(previousCiphertext, currentCiphertext) {
  if (
    typeof previousCiphertext !== "string" ||
    typeof currentCiphertext !== "string" ||
    previousCiphertext.length === 0 ||
    currentCiphertext.length === 0
  ) {
    return {
      comparable: false,
      percentage: null,
      changedChars: 0,
      maxLength: 0
    };
  }

  const maxLength = Math.max(previousCiphertext.length, currentCiphertext.length);
  let changedChars = 0;

  for (let index = 0; index < maxLength; index += 1) {
    if (previousCiphertext[index] !== currentCiphertext[index]) {
      changedChars += 1;
    }
  }

  return {
    comparable: true,
    percentage: (changedChars / maxLength) * 100,
    changedChars,
    maxLength
  };
}

/**
 * Memindai ciphertext aktual untuk mendeteksi kebocoran format (angka, prefix perintah,
 * simbol mata uang, atau pemisah kata) akibat enkripsi parsial pada alfabet A-Z.
 *
 * @param {string} ciphertext Teks tersandi yang tertangkap Sniffer.
 * @param {string} algorithm Mode cipher pengirim.
 * @returns {{
 *   hasLeak: boolean,
 *   severity: "HIGH"|"NONE",
 *   leakedTokens: string[],
 *   summary: string
 * }} Hasil inspeksi kebocoran format.
 */
export function detectFormatLeakage(ciphertext, algorithm) {
  const source = String(ciphertext ?? "");
  if (source.length === 0) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Belum ada payload untuk diinspeksi."
    };
  }

  if (algorithm === CIPHER_MODES.DYNAMIC_SUB) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Tidak ada kebocoran format: seluruh pesan & struktur JSON disamarkan pada ruang ASCII-95 dengan salt acak."
    };
  }

  const leakedTokens = [];
  const digitMatches = source.match(/\d[\d.,-]*/g) ?? [];
  for (const token of digitMatches) {
    if (!leakedTokens.includes(token)) {
      leakedTokens.push(token);
    }
  }

  const symbolMatches = source.match(/[\/#@:&]/g) ?? [];
  for (const symbol of symbolMatches) {
    if (!leakedTokens.includes(symbol)) {
      leakedTokens.push(symbol);
    }
  }

  const spaceCount = (source.match(/ /g) ?? []).length;
  if (spaceCount > 0) {
    leakedTokens.push(`spasi(${spaceCount})`);
  }

  if (leakedTokens.length === 0) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Mode mod 26 aktif: huruf tergeser, namun non-huruf (jika ada) tetap passthrough."
    };
  }

  return {
    hasLeak: true,
    severity: "HIGH",
    leakedTokens,
    summary: `FORMAT LEAKAGE TERDETEKSI (${algorithm}): Pola non-huruf terbaca telanjang -> ${leakedTokens.join(", ")}`
  };
}

function formatCharLabel(char) {
  if (char === " ") {
    return "[spasi]";
  }
  if (char === "\n") {
    return "[\\n]";
  }
  if (char === "\t") {
    return "[\\t]";
  }
  return char;
}
