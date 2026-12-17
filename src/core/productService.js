/**
 * @fileoverview Layanan bisnis manajemen produk mewah VeriSeal: validasi form, preset,
 * generator batch, pre-seeding 3 produk awal, status REVOKED, lifecycle trail,
 * log insiden pemalsuan, laporan penjual, dan koleksi barang asli pembeli.
 */

import { CIPHER_MODES, DEFAULT_KEYS, encryptProductTag } from "../crypto/cipherFactory.js";
import { assertAdminRole } from "./authService.js";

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
 * Membentuk satu entri jejak siklus hidup (Lifecycle Trail) produk.
 *
 * @param {string} event Nama event (`DITERBITKAN`, `DIKLAIM`, `PERCOBAAN_KLONING`, `DICABUT`, `DIPULIHKAN`).
 * @param {string} actor Aktor pelaksana (`admin`, `pembeli`, atau `system`).
 * @param {string} detail Keterangan ringkas event.
 * @param {number} [timestamp=Date.now()] Epoch ms kejadian.
 * @returns {{ event: string, timestamp: number, actor: string, detail: string }} Entri riwayat.
 */
export function createLifecycleEvent(event, actor, detail, timestamp = Date.now()) {
  return {
    event: String(event),
    timestamp: Number.isFinite(timestamp) ? timestamp : Date.now(),
    actor: String(actor || "system"),
    detail: String(detail || "")
  };
}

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
 * Menghasilkan 1 entri produk terenkripsi beserta jejak siklus hidup awal (`DITERBITKAN`).
 *
 * @param {{
 *   product: { name: string, category: string, serial: string, batch: string, price: string },
 *   algorithm: string,
 *   masterKey: string|number,
 *   timestamp?: number,
 *   actor?: string
 * }} params Parameter pembuatan kode.
 * @returns {{ ok: boolean, record?: object, salt?: string, reason?: string }} Hasil generasi produk.
 */
export function createProductTagRecord({
  product,
  algorithm,
  masterKey,
  timestamp,
  actor = "admin"
}) {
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
    claimedAt: null,
    revoked: false,
    revokedReason: "",
    history: [
      createLifecycleEvent(
        "DITERBITKAN",
        actor,
        `Tag ${encrypted.prefix} diterbitkan oleh pabrik.`,
        createdAt
      )
    ]
  };

  return { ok: true, record, salt: encrypted.salt };
}

/**
 * Menghasilkan 5 entri produk berurutan (`-01` s.d. `-05`) untuk pengujian frekuensi & avalanche.
 *
 * @param {{
 *   baseProduct: { name: string, category: string, serial: string, batch: string, price: string },
 *   algorithm: string,
 *   masterKey: string|number,
 *   count?: number,
 *   actor?: string
 * }} params Parameter batch generator.
 * @returns {{ ok: boolean, records?: object[], reason?: string }} Daftar produk hasil batch.
 */
export function createBatchProductRecords({
  baseProduct,
  algorithm,
  masterKey,
  count = 5,
  actor = "admin"
}) {
  const validation = validateProductInput(baseProduct);
  if (!validation.valid) {
    return { ok: false, reason: validation.message };
  }

  const base = validation.normalized;
  const baseTime = Date.now();
  const records = [];

  for (let index = 1; index <= count; index += 1) {
    const suffix = String(index).padStart(2, "0");
    const created = createProductTagRecord({
      product: { ...base, serial: `${base.serial}-${suffix}` },
      algorithm,
      masterKey,
      timestamp: baseTime + index,
      actor
    });

    if (!created.ok) {
      return { ok: false, reason: created.reason };
    }
    records.push(created.record);
  }

  return { ok: true, records };
}

/**
 * Membuat data awal realistis (Smart Pre-Seeding) berisi 3 produk terenkripsi `dynamic-sub`:
 * 1) Air Jordan 1 Retro High (BELUM DIKLAIM)
 * 2) Hermès Birkin 30 (SUDAH DIKLAIM -> siap demo CLONED_CODE + koleksi pembeli)
 * 3) Rolex Submariner Date (REVOKED -> siap demo REVOKED_CODE)
 *
 * @param {string} [masterKey] Kunci merek aktif (default `VSEAL-MASTER-2026`).
 * @returns {{
 *   activeAlgorithm: string,
 *   activeBrandKey: string,
 *   products: object[],
 *   claimedTokens: object[],
 *   buyerCollections: Record<string, object[]>,
 *   securityIncidents: object[],
 *   verificationHistory: object[]
 * }} Dataset awal terenkripsi penuh.
 */
export function seedInitialRegistry(masterKey = DEFAULT_KEYS[CIPHER_MODES.DYNAMIC_SUB]) {
  const now = Date.now();
  const keyToUse = masterKey || DEFAULT_KEYS[CIPHER_MODES.DYNAMIC_SUB];

  const jordan = createProductTagRecord({
    product: {
      name: "Air Jordan 1 Retro High",
      category: "Sepatu",
      serial: "AJ1-SEED-001",
      batch: "BATCH-01A",
      price: "Rp3.250.000"
    },
    algorithm: CIPHER_MODES.DYNAMIC_SUB,
    masterKey: keyToUse,
    timestamp: now - 300000,
    actor: "admin"
  });

  const hermes = createProductTagRecord({
    product: {
      name: "Hermès Birkin 30",
      category: "Tas",
      serial: "HRM-SEED-030",
      batch: "BATCH-04C",
      price: "Rp195.000.000"
    },
    algorithm: CIPHER_MODES.DYNAMIC_SUB,
    masterKey: keyToUse,
    timestamp: now - 200000,
    actor: "admin"
  });

  const claimedAt = now - 120000;
  hermes.record.claimedAt = claimedAt;
  hermes.record.history.push(
    createLifecycleEvent("DIKLAIM", "pembeli", "Klaim keaslian pertama terverifikasi.", claimedAt)
  );

  const hermesToken = `${hermes.salt}:${hermes.record.createdAt}`;
  const claimedTokens = [
    {
      token: hermesToken,
      claimedAt,
      serial: hermes.record.serial,
      productName: hermes.record.name
    }
  ];

  const buyerCollections = {
    pembeli: [
      {
        id: `COL-${claimedAt}`,
        name: hermes.record.name,
        category: hermes.record.category,
        serial: hermes.record.serial,
        batch: hermes.record.batch,
        price: hermes.record.price,
        algorithm: hermes.record.algorithm,
        claimedAt,
        codeSnippet: truncateText(hermes.record.code, 42)
      }
    ]
  };

  const rolex = createProductTagRecord({
    product: {
      name: "Rolex Submariner Date",
      category: "Jam Tangan",
      serial: "RLX-SEED-409",
      batch: "BATCH-09B",
      price: "Rp168.500.000"
    },
    algorithm: CIPHER_MODES.DYNAMIC_SUB,
    masterKey: keyToUse,
    timestamp: now - 100000,
    actor: "admin"
  });

  rolex.record.revoked = true;
  rolex.record.revokedReason = "Unit dilaporkan hilang saat distribusi.";
  rolex.record.history.push(
    createLifecycleEvent("DICABUT", "admin", rolex.record.revokedReason, now - 60000)
  );

  return {
    activeAlgorithm: CIPHER_MODES.DYNAMIC_SUB,
    activeBrandKey: keyToUse,
    products: [jordan.record, hermes.record, rolex.record],
    claimedTokens,
    buyerCollections,
    securityIncidents: [],
    verificationHistory: []
  };
}

/**
 * Mencari entri produk di katalog berdasarkan kode persis atau kecocokan nomor seri + algoritma.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {string} rawCode Kode tag produk.
 * @param {{ serial?: string }|null} [decryptedProduct] Data produk hasil dekripsi (opsional).
 * @param {string} [algorithm] Mode cipher (opsional).
 * @returns {object|null} Entri katalog yang cocok atau null.
 */
export function findCatalogProduct(products, rawCode, decryptedProduct = null, algorithm = "") {
  const normalizedCode = String(rawCode ?? "").trim();
  const byCode = products.find((item) => item.code === normalizedCode);
  if (byCode) {
    return byCode;
  }

  if (decryptedProduct && typeof decryptedProduct.serial === "string") {
    return (
      products.find(
        (item) =>
          item.serial === decryptedProduct.serial &&
          (!algorithm || item.algorithm === algorithm)
      ) || null
    );
  }

  return null;
}

/**
 * Mengubah status pencabutan (Revoke / Restore) suatu produk oleh Admin Pabrik.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {string} productId ID unik produk.
 * @param {string} reason Alasan pencabutan tag.
 * @param {object|null} session Sesi aktif pengguna (wajib ADMIN_PABRIK).
 * @returns {{ ok: boolean, product?: object, reason?: string }} Hasil operasi revoke.
 */
export function toggleRevokeProduct(products, productId, reason, session) {
  const guard = assertAdminRole(session);
  if (!guard.authorized) {
    return { ok: false, reason: guard.reason };
  }

  const target = products.find((item) => item.id === productId);
  if (!target) {
    return { ok: false, reason: "Produk tidak ditemukan di katalog." };
  }

  target.revoked = !target.revoked;
  if (!Array.isArray(target.history)) {
    target.history = [];
  }

  if (target.revoked) {
    const cleanReason =
      String(reason ?? "").trim() || "Tag dicabut oleh Admin Pabrik (indikasi hilang/curi).";
    target.revokedReason = cleanReason;
    target.history.push(createLifecycleEvent("DICABUT", session.username, cleanReason));
  } else {
    target.revokedReason = "";
    target.history.push(
      createLifecycleEvent("DIPULIHKAN", session.username, "Status produk dipulihkan oleh Admin.")
    );
  }

  return { ok: true, product: target };
}

/**
 * Memperbarui status klaim serta mencatat event `DIKLAIM` pada lifecycle produk.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {string} verifiedCode Kode tag yang dinyatakan AUTHENTIC.
 * @param {number} claimedAt Epoch ms klaim pertama.
 * @param {string} [actor="pembeli"] Akun pengklaim.
 * @returns {boolean} True jika entri katalog ditemukan & diperbarui.
 */
export function markCatalogProductClaimed(products, verifiedCode, claimedAt, actor = "pembeli") {
  const target = findCatalogProduct(products, verifiedCode);
  if (!target || target.claimedAt !== null) {
    return false;
  }

  target.claimedAt = claimedAt;
  if (!Array.isArray(target.history)) {
    target.history = [];
  }
  target.history.push(
    createLifecycleEvent("DIKLAIM", actor, "Klaim keaslian pertama berhasil.", claimedAt)
  );
  return true;
}

/**
 * Menambahkan catatan event ke jejak siklus hidup produk di katalog.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {string} rawCode Kode tag produk.
 * @param {object|null} productData Data produk hasil dekripsi.
 * @param {string} algorithm Mode cipher.
 * @param {string} event Event lifecycle (`PERCOBAAN_KLONING`, dll).
 * @param {string} actor Pelaku aksi.
 * @param {string} detail Keterangan singkat.
 */
export function appendCatalogLifecycleEvent(
  products,
  rawCode,
  productData,
  algorithm,
  event,
  actor,
  detail
) {
  const target = findCatalogProduct(products, rawCode, productData, algorithm);
  if (!target) {
    return;
  }
  if (!Array.isArray(target.history)) {
    target.history = [];
  }
  target.history.push(createLifecycleEvent(event, actor, detail));
}

/**
 * Membentuk entri Log Insiden Pemalsuan untuk ditampilkan di dasbor Admin.
 *
 * @param {{
 *   buyerAccount: string,
 *   threatType: string,
 *   product?: { name?: string, serial?: string } | null,
 *   rawCode: string
 * }} params Data insiden keamanan.
 * @returns {object} Record insiden baru.
 */
export function createSecurityIncident({ buyerAccount, threatType, product, rawCode }) {
  const timestamp = Date.now();
  return {
    id: `INC-${timestamp}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
    timestamp,
    buyerAccount: String(buyerAccount || "pembeli"),
    threatType: String(threatType),
    productName: product?.name ? String(product.name) : "-",
    serial: product?.serial ? String(product.serial) : "-",
    codeSnippet: truncateText(String(rawCode ?? "").trim(), 44),
    sellerReport: null
  };
}

/**
 * Menyimpan laporan nama toko & catatan dari Pembeli pada entri insiden terkait.
 *
 * @param {object[]} incidents Array `securityIncidents`.
 * @param {string} incidentId ID insiden target.
 * @param {string} rawStoreName Nama toko/marketplace.
 * @param {string} rawNote Catatan tambahan pembeli.
 * @returns {{ ok: boolean, incident?: object, reason?: string }} Hasil penyimpanan laporan.
 */
export function submitSellerReport(incidents, incidentId, rawStoreName, rawNote) {
  const storeName = String(rawStoreName ?? "").trim();
  const note = String(rawNote ?? "").trim();

  if (!storeName) {
    return {
      ok: false,
      reason: "Nama toko atau tautan marketplace wajib diisi sebelum mengirim laporan."
    };
  }

  const target = incidents.find((entry) => entry.id === incidentId);
  if (!target) {
    return {
      ok: false,
      reason: "Insiden referensi tidak ditemukan."
    };
  }

  target.sellerReport = {
    storeName,
    note: note || "-",
    submittedAt: Date.now()
  };

  return { ok: true, incident: target };
}

/**
 * Menambahkan produk berstatus AUTHENTIC ke koleksi barang asli milik akun pembeli.
 *
 * @param {Record<string, object[]>} buyerCollections Peta koleksi per username.
 * @param {string} buyerAccount Username pembeli.
 * @param {{ name: string, category: string, serial: string, batch: string, price: string }} product Data produk.
 * @param {string} algorithm Mode cipher.
 * @param {number} claimedAt Waktu klaim.
 * @param {string} rawCode Kode tag produk.
 */
export function addProductToBuyerCollection(
  buyerCollections,
  buyerAccount,
  product,
  algorithm,
  claimedAt,
  rawCode
) {
  const account = String(buyerAccount || "pembeli");
  if (!Array.isArray(buyerCollections[account])) {
    buyerCollections[account] = [];
  }

  const list = buyerCollections[account];
  const snippet = truncateText(String(rawCode ?? "").trim(), 42);
  const alreadyExists = list.some(
    (item) => item.serial === product.serial && item.claimedAt === claimedAt
  );

  if (!alreadyExists) {
    list.push({
      id: `COL-${claimedAt}-${Math.random().toString(36).slice(2, 5).toUpperCase()}`,
      name: product.name,
      category: product.category,
      serial: product.serial,
      batch: product.batch,
      price: product.price,
      algorithm,
      claimedAt,
      codeSnippet: snippet
    });
  }
}

/**
 * Menyaring daftar katalog produk berdasarkan kata kunci nama/seri dan kategori.
 *
 * @param {object[]} products Daftar seluruh produk.
 * @param {{ searchQuery?: string, category?: string }} [filters] Kriteria penyaringan.
 * @returns {object[]} Daftar produk terfilter.
 */
export function filterCatalogProducts(products, { searchQuery = "", category = "ALL" } = {}) {
  const query = String(searchQuery ?? "").trim().toLowerCase();
  const selectedCategory = String(category ?? "ALL").trim();

  return products.filter((item) => {
    const matchesCategory = selectedCategory === "ALL" || item.category === selectedCategory;
    if (!matchesCategory) {
      return false;
    }

    if (!query) {
      return true;
    }

    return (
      item.name.toLowerCase().includes(query) ||
      item.serial.toLowerCase().includes(query) ||
      item.batch.toLowerCase().includes(query)
    );
  });
}

/**
 * Menghitung 4 metrik operasional aktual dasbor Admin dari state terkini.
 *
 * @param {object[]} products Daftar produk di katalog.
 * @param {object[]} incidents Daftar insiden keamanan.
 * @returns {{
 *   totalProducts: number,
 *   claimedProducts: number,
 *   revokedProducts: number,
 *   totalIncidents: number
 * }} Statistik aktual.
 */
export function computeAdminStats(products, incidents) {
  const safeProducts = Array.isArray(products) ? products : [];
  const safeIncidents = Array.isArray(incidents) ? incidents : [];

  return {
    totalProducts: safeProducts.length,
    claimedProducts: safeProducts.filter((item) => item.claimedAt !== null).length,
    revokedProducts: safeProducts.filter((item) => item.revoked === true).length,
    totalIncidents: safeIncidents.length
  };
}

function truncateText(text, maxLength) {
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength)}...`;
}
