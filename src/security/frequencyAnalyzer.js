/**
 * @fileoverview Analisis kriptanalisis real-time untuk VeriSeal: agregasi frekuensi
 * karakter, Shannon Entropy, Avalanche Effect %, dan deteksi kebocoran format (Format Leakage).
 * Murni perhitungan matematika tanpa ketergantungan DOM.
 */

import { CIPHER_MODES, stripProtocolPrefix } from "../crypto/cipherFactory.js";

/**
 * Menghitung distribusi frekuensi karakter dan Shannon Entropy dari sekumpulan kode produk.
 * Prefix protokol (`CSR::`, `VIG::`, `DYN::`) dilepas terlebih dahulu agar hanya payload
 * ciphertext yang dianalisis secara objektif.
 * Rumus Shannon Entropy: H(X) = -sum(p_i * log2(p_i))
 *
 * @param {string|string[]} rawCodes Satu kode atau array kode tag produk.
 * @returns {{
 *   totalChars: number,
 *   uniqueChars: number,
 *   entropyBits: number,
 *   maxReferenceBits: number,
 *   frequencies: Array<{ char: string, label: string, count: number, percentage: number }>,
 *   topChar: { char: string, label: string, count: number, percentage: number } | null
 * }} Ringkasan distribusi dan entropi aktual.
 */
export function analyzeCiphertextTraffic(rawCodes) {
  const list = Array.isArray(rawCodes) ? rawCodes : [rawCodes];
  const combined = list
    .filter((item) => typeof item === "string")
    .map((item) => stripProtocolPrefix(item))
    .join("");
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
 * kode produk berurutan (setelah melepas prefix protokol).
 *
 * @param {string|null|undefined} previousCode Kode tag produk sebelumnya.
 * @param {string|null|undefined} currentCode Kode tag produk terbaru.
 * @returns {{
 *   comparable: boolean,
 *   percentage: number|null,
 *   changedChars: number,
 *   maxLength: number
 * }} Hasil perhitungan perubahan aktual.
 */
export function calculateAvalancheRate(previousCode, currentCode) {
  const prev = stripProtocolPrefix(previousCode);
  const curr = stripProtocolPrefix(currentCode);

  if (prev.length === 0 || curr.length === 0) {
    return {
      comparable: false,
      percentage: null,
      changedChars: 0,
      maxLength: 0
    };
  }

  const maxLength = Math.max(prev.length, curr.length);
  let changedChars = 0;

  for (let index = 0; index < maxLength; index += 1) {
    if (prev[index] !== curr[index]) {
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
 * Memindai payload ciphertext untuk mendeteksi kebocoran format (angka seri, nominal harga,
 * pembatas JSON, atau spasi) akibat enkripsi parsial pada alfabet A-Z.
 *
 * @param {string} rawCode Kode produk berprefix.
 * @param {string} algorithm Mode cipher produk.
 * @returns {{
 *   hasLeak: boolean,
 *   severity: "HIGH"|"NONE",
 *   leakedTokens: string[],
 *   summary: string
 * }} Hasil inspeksi kebocoran format.
 */
export function detectFormatLeakage(rawCode, algorithm) {
  const payload = stripProtocolPrefix(rawCode);
  if (payload.length === 0) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Belum ada kode produk pada mode ini untuk diinspeksi."
    };
  }

  if (algorithm === CIPHER_MODES.DYNAMIC_SUB) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Tidak ada kebocoran format: seluruh data produk dan struktur JSON disamarkan dalam ASCII-94 non-spasi dengan salt acak."
    };
  }

  const leakedTokens = [];
  const digitMatches = payload.match(/\d[\d.,-]*/g) ?? [];
  for (const token of digitMatches) {
    if (!leakedTokens.includes(token)) {
      leakedTokens.push(token);
    }
  }

  const delimiterMatches = payload.match(/[{}"':,#-]/g) ?? [];
  for (const symbol of delimiterMatches) {
    if (!leakedTokens.includes(symbol)) {
      leakedTokens.push(symbol);
    }
  }

  const spaceCount = (payload.match(/ /g) ?? []).length;
  if (spaceCount > 0) {
    leakedTokens.push(`spasi(${spaceCount})`);
  }

  if (leakedTokens.length === 0) {
    return {
      hasLeak: false,
      severity: "NONE",
      leakedTokens: [],
      summary: "Mode mod 26 aktif: huruf alfabet tergeser, namun karakter non-huruf dibiarkan passthrough."
    };
  }

  return {
    hasLeak: true,
    severity: "HIGH",
    leakedTokens,
    summary: `FORMAT LEAKAGE TERDETEKSI (${algorithm}): Angka seri/harga & pembatas JSON terbaca telanjang -> ${leakedTokens.slice(0, 12).join(", ")}`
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
