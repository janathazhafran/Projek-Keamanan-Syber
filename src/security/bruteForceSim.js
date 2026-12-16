/**
 * @fileoverview Simulasi serangan Brute Force otomatis untuk Caesar Cipher (26 shift)
 * beserta pengukuran durasi eksekusi riil (ms) dan skor keterbacaan kandidat plaintext.
 * Murni logika tanpa ketergantungan DOM.
 */

import { decryptCaesar } from "../crypto/caesar.js";

const ALPHABET_SHIFTS = 26;

const COMMON_HELPDESK_TOKENS = [
  "help",
  "saldo",
  "tiket",
  "simpan",
  "vault",
  "reset",
  "pin",
  "rp",
  "aman",
  "status",
  "aktif",
  "halo",
  "kunci",
  "sandi",
  "bot",
  "yang",
  "dan",
  "atau",
  "untuk",
  "dari",
  "ini",
  "itu",
  "the",
  "and"
];

const VOWELS = new Set(["a", "i", "u", "e", "o"]);

/**
 * Menjalankan serangan exhaustive search pada seluruh 26 kemungkinan shift Caesar
 * dan mengurutkan kandidat berdasarkan skor keterbacaan bahasa Indonesia/Inggris.
 *
 * @param {string} ciphertext Teks tersandi yang tertangkap di Sniffer.
 * @returns {{
 *   durationMs: number,
 *   bestShift: number,
 *   bestCandidate: string,
 *   bestScore: number,
 *   candidates: Array<{ shift: number, plaintext: string, score: number, isRecommended: boolean }>
 * }} Hasil lengkap simulasi 26 percobaan shift.
 */
export function runCaesarBruteForce(ciphertext) {
  const source = String(ciphertext ?? "");
  const startTime = getHighResTimestamp();

  const rawCandidates = [];
  for (let shift = 0; shift < ALPHABET_SHIFTS; shift += 1) {
    const candidatePlaintext = decryptCaesar(source, shift);
    const score = scoreReadability(candidatePlaintext);
    rawCandidates.push({
      shift,
      plaintext: candidatePlaintext,
      score
    });
  }

  let bestEntry = rawCandidates[0];
  for (const candidate of rawCandidates) {
    if (candidate.score > bestEntry.score) {
      bestEntry = candidate;
    }
  }

  const endTime = getHighResTimestamp();
  const durationMs = Math.max(0.01, endTime - startTime);

  const candidates = rawCandidates.map((entry) => ({
    ...entry,
    isRecommended: entry.shift === bestEntry.shift
  }));

  return {
    durationMs,
    bestShift: bestEntry.shift,
    bestCandidate: bestEntry.plaintext,
    bestScore: bestEntry.score,
    candidates
  };
}

function getHighResTimestamp() {
  if (typeof globalThis.performance !== "undefined" && typeof globalThis.performance.now === "function") {
    return globalThis.performance.now();
  }
  return Date.now();
}

function scoreReadability(text) {
  if (text.length === 0) {
    return 0;
  }

  const lower = text.toLowerCase();
  let score = 0;

  for (const keyword of COMMON_HELPDESK_TOKENS) {
    if (lower.includes(keyword)) {
      score += 25 + keyword.length * 3;
    }
  }

  if (lower.startsWith("/")) {
    score += 10;
  }

  let letterCount = 0;
  let vowelCount = 0;
  for (let index = 0; index < lower.length; index += 1) {
    const code = lower.charCodeAt(index);
    if (code >= 97 && code <= 122) {
      letterCount += 1;
      if (VOWELS.has(lower[index])) {
        vowelCount += 1;
      }
    }
  }

  if (letterCount > 0) {
    const vowelRatio = vowelCount / letterCount;
    const distanceFromNaturalVowelRatio = Math.abs(vowelRatio - 0.38);
    score += Math.max(0, 20 - distanceFromNaturalVowelRatio * 40);
  }

  return Number(score.toFixed(2));
}
