/**
 * @fileoverview Layanan bisnis manajemen produk mewah, validasi form, preset demo,
 * generator batch 5x, dan pembaruan status klaim katalog VeriSeal.
 */

import { encryptProductTag } from "../crypto/cipherFactory.js";

export const PRODUCT_CATEGORIES = Object.freeze([
  "Sepatu",
  "Tas",
  "Jam Tangan",
  "Aksesori"
]);

export const PRODUCT_PRESETS = Object.freeze({
  jordan: {
    name: "Air Jordan 1 Retro High OG",
    category: "Sepatu",
    serial: "AJ1-2026-001",
    batch: "BATCH-01A",
    price: "Rp3.250.000"
  },
  hermes: {
    name: "Hermès Birkin 25 Togo",
    category: "Tas",
    serial: "HRM-2026-088",
    batch: "BATCH-04C",
    price: "Rp185.000.000"
  },
  rolex: {
    name: "Rolex Submariner Date 41",
    category: "Jam Tangan",
    serial: "RLX-2026-409",
    batch: "BATCH-09B",
    price: "Rp168.500.000"
  }
});

/**
 * Memvalidasi kelengkapan seluruh field form produk pabrik.
 *
 * @param {{ name: string, category: string, serial: string, batch: string, price: string }} input Input form.
 * @returns {{ valid: boolean, normalized?: object, message: string }} Hasil validasi.
 */
export function validateProductInput(input) {
  const name = String(input?.name ?? "").trim();
  const category = String(input?.category ?? "").trim();
  const serial = String(input?.serial ?? "").trim();
  const batch = String(input?.batch ?? "").trim();
  const price = String(input?.price ?? "").trim();

  if (!name) {
    return { valid: false, message: "Nama produk wajib diisi." };
  }
  if (!PRODUCT_CATEGORIES.includes(category)) {
    return { valid: false, message: "Kategori produk tidak valid." };
  }
  if (!serial) {
    return { valid: false, message: "Nomor seri produk wajib diisi." };
  }
  if (!batch) {
    return { valid: false, message: "Batch produksi wajib diisi." };
  }
  if (!price) {
    return { valid: false, message: "Harga resmi produk wajib diisi." };
  }

  return {
    valid: true,
    normalized: { name, category, serial, batch, price },
    message: "Data produk valid."
  };
}

/**
 * Menghasilkan 1 entri produk beserta kode tag terenkripsi untuk didaftarkan ke katalog.
 *
 * @param {{
 *   product: { name: string, category: string, serial: string, batch: string, price: string },
 *   algorithm: string,
 *   masterKey: string|number,
 *   timestamp?: number
 * }} params Parameter pembuatan kode.
 * @returns {{ ok: boolean, record?: object, reason?: string }} Hasil generasi produk.
 */
export function createProductTagRecord({ product, algorithm, masterKey, timestamp }) {
  const validation = validateProductInput(product);
  if (!validation.valid) {
    return { ok: false, reason: validation.message };
  }

  const normalized = validation.normalized;
  const encrypted = encryptProductTag(algorithm, normalized, masterKey, { timestamp });

  if (!encrypted.ok) {
    return { ok: false, reason: encrypted.reason || "Gagal mengenkripsi kode produk." };
  }

  const createdAt = encrypted.timestamp;
  const record = {
    id: `PRD-${createdAt}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
    name: normalized.name,
    category: normalized.category,
    serial: normalized.serial,
    batch: normalized.batch,
    price: normalized.price,
    algorithm,
    prefix: encrypted.prefix,
    code: encrypted.code,
    createdAt,
    claimedAt: null
  };

  return { ok: true, record };
}

/**
 * Menghasilkan 5 entri produk berurutan (`-01` s.d. `-05`) untuk pengujian distribusi
 * frekuensi, entropi, dan pola Format Leakage (SEC-02).
 *
 * @param {{
 *   baseProduct: { name: string, category: string, serial: string, batch: string, price: string },
 *   algorithm: string,
 *   masterKey: string|number,
 *   count?: number
 * }} params Parameter batch generator.
 * @returns {{ ok: boolean, records?: object[], reason?: string }} Daftar produk hasil batch.
 */
export function createBatchProductRecords({ baseProduct, algorithm, masterKey, count = 5 }) {
  const validation = validateProductInput(baseProduct);
  if (!validation.valid) {
    return { ok: false, reason: validation.message };
  }

  const base = validation.normalized;
  const baseTime = Date.now();
  const records = [];

  for (let index = 1; index <= count; index += 1) {
    const suffix = String(index).padStart(2, "0");
    const itemProduct = {
      ...base,
      serial: `${base.serial}-${suffix}`
    };
    const created = createProductTagRecord({
      product: itemProduct,
      algorithm,
      masterKey,
      timestamp: baseTime + index
    });

    if (!created.ok) {
      return { ok: false, reason: created.reason };
    }
    records.push(created.record);
  }

  return { ok: true, records };
}

/**
 * Memperbarui status klaim pada entri katalog berdasarkan kecocokan kode tag.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {string} verifiedCode Kode tag yang baru saja dinyatakan AUTHENTIC.
 * @param {number} claimedAt Epoch ms saat klaim pertama terjadi.
 * @returns {boolean} True jika ada entri katalog yang diperbarui.
 */
export function markCatalogProductClaimed(products, verifiedCode, claimedAt) {
  const normalizedCode = String(verifiedCode ?? "").trim();
  const target = products.find((item) => item.code === normalizedCode);
  if (!target || target.claimedAt !== null) {
    return false;
  }

  target.claimedAt = claimedAt;
  return true;
}
