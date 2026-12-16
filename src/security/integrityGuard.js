/**
 * @fileoverview Penjaga integritas paket (Integrity Guard) untuk mendeteksi secara
 * deterministik: INVALID_KEY, TAMPERED_PACKET, dan REPLAY_ATTACK (berbasis Set).
 * Murni logika tanpa ketergantungan DOM.
 */

import { CIPHER_MODES, decryptWithMode } from "../crypto/cipherFactory.js";

export const SECURITY_STATUS = Object.freeze({
  VERIFIED: "VERIFIED",
  INVALID_KEY: "INVALID_KEY",
  TAMPERED_PACKET: "TAMPERED_PACKET",
  REPLAY_ATTACK: "REPLAY_ATTACK"
});

/**
 * Membuat instance Integrity Guard dengan cache token replay terisolasi (`Set`).
 *
 * @returns {{
 *   verifyAndDecrypt: (params: { algorithm: string, ciphertext: string, key: string|number }) => object,
 *   hasSeenToken: (token: string) => boolean,
 *   getSeenTokenCount: () => number,
 *   resetReplayCache: () => void
 * }} API Integrity Guard.
 */
export function createIntegrityGuard() {
  const seenReplayTokens = new Set();

  /**
   * Memverifikasi dan mendekripsi paket yang tiba di sisi Bot.
   * Urutan deterministik untuk dynamic-sub:
   * 1. Cek header "AUTH" -> gagal berarti INVALID_KEY.
   * 2. Cek JSON body & tag "VERIFIED" -> gagal berarti TAMPERED_PACKET.
   * 3. Cek `salt:ts` di `Set` -> duplikat berarti REPLAY_ATTACK.
   *
   * @param {{ algorithm: string, ciphertext: string, key: string|number }} params Parameter dekripsi paket.
   * @returns {{
   *   ok: boolean,
   *   status: string,
   *   plaintext?: string,
   *   replayToken?: string,
   *   hasCryptographicAuth: boolean,
   *   reason: string
   * }} Hasil verifikasi keamanan paket.
   */
  function verifyAndDecrypt({ algorithm, ciphertext, key }) {
    const result = decryptWithMode(algorithm, ciphertext, key);

    if (!result.ok) {
      return {
        ok: false,
        status: result.status || SECURITY_STATUS.INVALID_KEY,
        hasCryptographicAuth: algorithm === CIPHER_MODES.DYNAMIC_SUB,
        reason: result.reason || "Paket ditolak oleh Integrity Guard."
      };
    }

    if (algorithm === CIPHER_MODES.DYNAMIC_SUB) {
      const replayToken = result.replayToken;
      if (typeof replayToken === "string" && seenReplayTokens.has(replayToken)) {
        return {
          ok: false,
          status: SECURITY_STATUS.REPLAY_ATTACK,
          replayToken,
          hasCryptographicAuth: true,
          reason: `Replay Attack terdeteksi! Token sesi (${replayToken}) sudah pernah diproses sebelumnya.`
        };
      }

      if (typeof replayToken === "string") {
        seenReplayTokens.add(replayToken);
      }

      return {
        ok: true,
        status: SECURITY_STATUS.VERIFIED,
        plaintext: result.plaintext,
        replayToken,
        hasCryptographicAuth: true,
        reason: 'Header "AUTH", tag payload "VERIFIED", dan keunikan salt:ts lolos seluruh pemeriksaan.'
      };
    }

    return {
      ok: true,
      status: SECURITY_STATUS.VERIFIED,
      plaintext: result.plaintext,
      hasCryptographicAuth: false,
      reason: `Dekripsi ${algorithm} selesai (Catatan: mode klasik mod 26 tidak memiliki proteksi integritas/replay).`
    };
  }

  function hasSeenToken(token) {
    return seenReplayTokens.has(token);
  }

  function getSeenTokenCount() {
    return seenReplayTokens.size;
  }

  function resetReplayCache() {
    seenReplayTokens.clear();
  }

  return {
    verifyAndDecrypt,
    hasSeenToken,
    getSeenTokenCount,
    resetReplayCache
  };
}
