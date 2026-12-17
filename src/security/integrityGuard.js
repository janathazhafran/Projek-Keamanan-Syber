/**
 * @fileoverview Penjaga integritas & anti-kloning VeriSeal (Integrity Guard).
 * Membedakan secara deterministik status: AUTHENTIC, CLONED_CODE, TAMPERED_CODE,
 * INVALID_KEY, dan INVALID_FORMAT, serta mendukung ekspor/hidrasi token klaim
 * agar status klaim bertahan persisten lintas sesi dan refresh halaman.
 */

import { CIPHER_MODES, decryptProductTag } from "../crypto/cipherFactory.js";

export const VERIFY_STATUS = Object.freeze({
  AUTHENTIC: "AUTHENTIC",
  CLONED_CODE: "CLONED_CODE",
  TAMPERED_CODE: "TAMPERED_CODE",
  INVALID_KEY: "INVALID_KEY",
  INVALID_FORMAT: "INVALID_FORMAT"
});

/**
 * Membuat instance Integrity Guard dengan penyimpanan token klaim persisten (`Map`).
 *
 * @returns {{
 *   verifyProductCode: (params: { code: string, key: string|number, recordClaim?: boolean }) => object,
 *   exportClaimedTokens: () => Array<{ token: string, claimedAt: number, serial: string, productName: string }>,
 *   hydrateClaimedTokens: (entries: unknown[]) => void,
 *   hasClaimedToken: (token: string) => boolean,
 *   getClaimedCount: () => number,
 *   resetClaimedTokens: () => void
 * }} API Integrity Guard.
 */
export function createIntegrityGuard() {
  const claimedTokens = new Map();

  /**
   * Memverifikasi keaslian kode tag produk dengan kunci verifier/brand.
   *
   * @param {{ code: string, key: string|number, recordClaim?: boolean }} params Input verifikasi.
   * @returns {{
   *   ok: boolean,
   *   status: string,
   *   algorithm?: string,
   *   isClassical?: boolean,
   *   product?: { name: string, category: string, serial: string, batch: string, price: string },
   *   claimedAt?: number,
   *   firstClaimedAt?: number,
   *   replayToken?: string,
   *   educationalWarning?: string,
   *   reason: string
   * }} Hasil verifikasi sertifikat produk.
   */
  function verifyProductCode({ code, key, recordClaim = true }) {
    const result = decryptProductTag(code, key);

    if (!result.ok) {
      return {
        ok: false,
        status: result.status || VERIFY_STATUS.INVALID_FORMAT,
        algorithm: result.algorithm,
        isClassical: result.isClassical,
        reason: result.reason || "Kode gagal diverifikasi."
      };
    }

    if (result.algorithm === CIPHER_MODES.DYNAMIC_SUB) {
      const token = result.replayToken;
      if (typeof token === "string" && claimedTokens.has(token)) {
        const firstClaim = claimedTokens.get(token);
        return {
          ok: false,
          status: VERIFY_STATUS.CLONED_CODE,
          algorithm: result.algorithm,
          isClassical: false,
          product: result.product,
          firstClaimedAt: firstClaim.claimedAt,
          replayToken: token,
          reason: `Kode produk asli (${result.product.serial}) sudah pernah diklaim sebelumnya. Indikasi penggandaan/kloning stiker QR.`
        };
      }

      const claimedAt = Date.now();
      if (recordClaim && typeof token === "string") {
        claimedTokens.set(token, {
          claimedAt,
          serial: result.product.serial,
          productName: result.product.name
        });
      }

      return {
        ok: true,
        status: VERIFY_STATUS.AUTHENTIC,
        algorithm: result.algorithm,
        isClassical: false,
        product: result.product,
        claimedAt,
        replayToken: token,
        reason: 'Header "AUTH", integritas payload JSON "VERIFIED", dan keunikan token salt:ts tervalidasi penuh.'
      };
    }

    return {
      ok: true,
      status: VERIFY_STATUS.AUTHENTIC,
      algorithm: result.algorithm,
      isClassical: true,
      product: result.product,
      claimedAt: Date.now(),
      educationalWarning:
        "Catatan Edukatif: Mode klasik (mod 26) tidak memiliki proteksi anti-cloning (token salt:ts) maupun anti-tampering pada isi data.",
      reason: `Dekripsi mode ${result.algorithm} berhasil tanpa proteksi anti-kloning.`
    };
  }

  function exportClaimedTokens() {
    const exported = [];
    for (const [token, info] of claimedTokens.entries()) {
      exported.push({
        token,
        claimedAt: info.claimedAt,
        serial: info.serial,
        productName: info.productName
      });
    }
    return exported;
  }

  function hydrateClaimedTokens(entries) {
    claimedTokens.clear();
    if (!Array.isArray(entries)) {
      return;
    }

    for (const entry of entries) {
      if (
        entry &&
        typeof entry === "object" &&
        typeof entry.token === "string" &&
        entry.token.length > 0 &&
        typeof entry.claimedAt === "number" &&
        Number.isFinite(entry.claimedAt)
      ) {
        claimedTokens.set(entry.token, {
          claimedAt: entry.claimedAt,
          serial: typeof entry.serial === "string" ? entry.serial : "",
          productName: typeof entry.productName === "string" ? entry.productName : ""
        });
      }
    }
  }

  function hasClaimedToken(token) {
    return claimedTokens.has(token);
  }

  function getClaimedCount() {
    return claimedTokens.size;
  }

  function resetClaimedTokens() {
    claimedTokens.clear();
  }

  return {
    verifyProductCode,
    exportClaimedTokens,
    hydrateClaimedTokens,
    hasClaimedToken,
    getClaimedCount,
    resetClaimedTokens
  };
}
