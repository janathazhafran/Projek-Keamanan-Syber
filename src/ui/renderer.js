/**
 * @fileoverview Lapisan rendering DOM VeriSeal yang aman dari XSS (100% textContent)
 * dan bersifat null-safe untuk seluruh elemen tambahan agar aman saat merge UI.
 */

const MAX_FREQUENCY_BARS = 18;
const INCIDENT_STATUSES = new Set([
  "CLONED_CODE",
  "TAMPERED_CODE",
  "INVALID_KEY",
  "REVOKED_CODE"
]);

/**
 * Memperbarui pesan validasi teks dengan status visual ok/error.
 *
 * @param {HTMLElement|null} target Elemen target pesan.
 * @param {boolean} isValid True jika valid.
 * @param {string} message Isi pesan.
 */
export function renderValidationMessage(target, isValid, message) {
  if (!target) {
    return;
  }
  target.className = isValid
    ? "validation-msg validation-msg--ok"
    : "validation-msg validation-msg--error";
  target.textContent = message;
}

/**
 * Merender 4 counter operasional Admin secara null-safe dari state aktual.
 *
 * @param {{
 *   totalEl: HTMLElement|null,
 *   claimedEl: HTMLElement|null,
 *   revokedEl: HTMLElement|null,
 *   incidentsEl: HTMLElement|null
 * }} targets Elemen counter.
 * @param {{
 *   totalProducts: number,
 *   claimedProducts: number,
 *   revokedProducts: number,
 *   totalIncidents: number
 * }} stats Statistik hasil `computeAdminStats`.
 */
export function renderAdminStats(targets, stats) {
  if (targets.totalEl) {
    targets.totalEl.textContent = String(stats.totalProducts);
  }
  if (targets.claimedEl) {
    targets.claimedEl.textContent = String(stats.claimedProducts);
  }
  if (targets.revokedEl) {
    targets.revokedEl.textContent = String(stats.revokedProducts);
  }
  if (targets.incidentsEl) {
    targets.incidentsEl.textContent = String(stats.totalIncidents);
  }
}

/**
 * Merender kartu pratinjau tag produk pada Admin Tab 1.
 *
 * @param {{
 *   summaryEl: HTMLElement|null,
 *   codeEl: HTMLElement|null,
 *   avalancheEl: HTMLElement|null,
 *   copyBtn: HTMLButtonElement|null
 * }} targets Elemen kartu tag.
 * @param {object|null} record Record produk terbaru.
 * @param {string} avalancheText Teks ringkasan avalanche.
 */
export function renderGeneratedTagCard(targets, record, avalancheText) {
  if (!targets.summaryEl || !targets.codeEl || !targets.avalancheEl || !targets.copyBtn) {
    return;
  }

  if (!record) {
    const emptyLine = document.createElement("p");
    emptyLine.className = "empty-placeholder";
    emptyLine.textContent =
      "Belum ada kode yang dihasilkan. Isi detail produk di kiri lalu klik Generate Kode Produk.";
    targets.summaryEl.replaceChildren(emptyLine);
    targets.codeEl.textContent = "Kode tag QR akan muncul di sini setelah dibuat.";
    targets.avalancheEl.textContent = "Avalanche: -- (buat minimal 2 kode untuk membandingkan)";
    targets.copyBtn.disabled = true;
    return;
  }

  const grid = document.createElement("dl");
  grid.className = "tag-meta-grid";

  const pairs = [
    ["Produk", record.name],
    ["Kategori", record.category],
    ["Nomor Seri", record.serial],
    ["Batch", record.batch],
    ["Harga", record.price],
    ["Mode Cipher", record.algorithm]
  ];

  for (const [label, value] of pairs) {
    const row = document.createElement("div");
    row.className = "tag-meta-row";

    const dt = document.createElement("dt");
    dt.textContent = label;

    const dd = document.createElement("dd");
    dd.textContent = value;

    row.append(dt, dd);
    grid.appendChild(row);
  }

  targets.summaryEl.replaceChildren(grid);
  targets.codeEl.textContent = record.code;
  targets.avalancheEl.textContent = avalancheText;
  targets.copyBtn.disabled = false;
}

/**
 * Merender tabel katalog produk beserta status klaim/revoke, lifecycle trail, dan tombol aksi.
 *
 * @param {HTMLElement|null} tbody Elemen `<tbody>` tabel katalog.
 * @param {HTMLElement|null} countBadge Elemen badge jumlah produk.
 * @param {object[]} filteredProducts Daftar produk yang lolos filter.
 * @param {number} [totalCount] Total seluruh produk di katalog.
 */
export function renderCatalogTable(tbody, countBadge, filteredProducts, totalCount = filteredProducts.length) {
  if (countBadge) {
    countBadge.textContent =
      filteredProducts.length === totalCount
        ? `${totalCount} Produk`
        : `${filteredProducts.length} / ${totalCount} Produk`;
  }

  if (!tbody) {
    return;
  }

  if (!filteredProducts || filteredProducts.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "table-empty-cell";
    td.textContent =
      totalCount === 0
        ? "Belum ada produk terdaftar di registry."
        : "Tidak ada produk yang cocok dengan kata kunci pencarian atau kategori.";
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...filteredProducts].reverse();

  for (const item of recentFirst) {
    const tr = document.createElement("tr");

    const tdSerial = document.createElement("td");
    tdSerial.className = "mono";
    tdSerial.textContent = item.serial;

    const tdName = document.createElement("td");
    const nameMain = document.createElement("div");
    nameMain.className = "table-product-name";
    nameMain.textContent = item.name;
    const nameSub = document.createElement("div");
    nameSub.className = "table-product-sub";
    nameSub.textContent = `${item.category} · ${item.batch} · ${item.price}`;
    tdName.append(nameMain, nameSub);

    const historyList = Array.isArray(item.history) ? item.history : [];
    if (historyList.length > 0) {
      const latestEv = historyList[historyList.length - 1];
      const details = document.createElement("details");
      details.className = "lifecycle-details";
      const summary = document.createElement("summary");
      summary.className = "lifecycle-summary";
      summary.textContent = `Riwayat (${historyList.length}): ${latestEv.event}`;
      details.appendChild(summary);

      const trailList = document.createElement("ul");
      trailList.className = "lifecycle-list";
      for (const ev of historyList) {
        const li = document.createElement("li");
        li.textContent = `[${ev.event} · ${formatDateTime(ev.timestamp)} · ${ev.actor}] ${ev.detail}`;
        trailList.appendChild(li);
      }
      details.appendChild(trailList);
      tdName.appendChild(details);
    }

    const tdAlgo = document.createElement("td");
    const algoBadge = document.createElement("span");
    algoBadge.className = "status-badge status-badge--info";
    algoBadge.textContent = item.algorithm;
    tdAlgo.appendChild(algoBadge);

    const tdCode = document.createElement("td");
    const codeSnippet = document.createElement("code");
    codeSnippet.className = "code-snippet";
    codeSnippet.textContent = truncateText(item.code, 38);
    tdCode.appendChild(codeSnippet);

    const tdStatus = document.createElement("td");
    const statusBadge = document.createElement("span");
    if (item.revoked) {
      statusBadge.className = "status-badge status-badge--danger";
      statusBadge.textContent = "DICABUT (REVOKED)";
    } else if (item.claimedAt !== null) {
      statusBadge.className = "status-badge status-badge--warn";
      statusBadge.textContent = "SUDAH DIKLAIM";
    } else {
      statusBadge.className = "status-badge status-badge--ok";
      statusBadge.textContent = "BELUM DIKLAIM";
    }
    tdStatus.appendChild(statusBadge);

    const tdAction = document.createElement("td");
    const actionWrap = document.createElement("div");
    actionWrap.className = "table-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn--secondary btn--sm";
    copyBtn.setAttribute("data-copy-code", item.code);
    copyBtn.textContent = "Salin Kode";

    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = item.revoked
      ? "btn btn--secondary btn--sm"
      : "btn btn--danger btn--sm";
    revokeBtn.setAttribute("data-revoke-id", item.id);
    revokeBtn.textContent = item.revoked ? "Pulihkan" : "Tarik Tag (Revoke)";

    actionWrap.append(copyBtn, revokeBtn);
    tdAction.appendChild(actionWrap);

    tr.append(tdSerial, tdName, tdAlgo, tdCode, tdStatus, tdAction);
    fragment.appendChild(tr);
  }

  tbody.replaceChildren(fragment);
}

/**
 * Merender daftar Log Insiden Pemalsuan & Laporan Penjual pada dasbor Admin Tab 2.
 *
 * @param {HTMLElement|null} container Elemen `[data-js="incident-log-list"]`.
 * @param {object[]} incidents Daftar insiden keamanan.
 */
export function renderIncidentLog(container, incidents) {
  if (!container) {
    return;
  }

  if (!incidents || incidents.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent = "Belum ada insiden pemalsuan atau klaim mencurigakan yang tercatat.";
    container.replaceChildren(empty);
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...incidents].reverse();

  for (const item of recentFirst) {
    const row = document.createElement("article");
    row.className = "incident-item";

    const head = document.createElement("div");
    head.className = "incident-item__head";

    const badge = document.createElement("span");
    badge.className = `status-badge status-badge--${statusTone(item.threatType)}`;
    badge.textContent = item.threatType;

    const title = document.createElement("strong");
    title.textContent =
      item.serial && item.serial !== "-"
        ? `${item.productName} (${item.serial})`
        : "Kode Tidak Dikenal / Dimodifikasi";

    const time = document.createElement("span");
    time.className = "incident-item__time mono";
    time.textContent = `${formatDateTime(item.timestamp)} · Akun: ${item.buyerAccount}`;

    head.append(badge, title, time);

    const codeLine = document.createElement("code");
    codeLine.className = "code-snippet";
    codeLine.textContent = item.codeSnippet;

    const reportLine = document.createElement("p");
    reportLine.className = item.sellerReport
      ? "incident-report-box"
      : "incident-report-empty";
    reportLine.textContent = item.sellerReport
      ? `Laporan Pembeli — Toko/Penjual: "${item.sellerReport.storeName}" · Catatan: ${item.sellerReport.note}`
      : "Belum ada laporan nama toko dari pembeli.";

    row.append(head, codeLine, reportLine);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender grafik batang distribusi frekuensi karakter di tab Audit Keamanan Cipher.
 *
 * @param {HTMLElement|null} container Kontainer chart frekuensi.
 * @param {{
 *   totalChars: number,
 *   uniqueChars: number,
 *   frequencies: Array<{ char: string, label: string, count: number, percentage: number }>
 * }} analysis Hasil `analyzeCiphertextTraffic`.
 * @param {string} algorithmName Nama algoritma yang sedang dianalisis.
 */
export function renderFrequencyChart(container, analysis, algorithmName) {
  if (!container) {
    return;
  }

  if (!analysis || analysis.totalChars === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent = `Belum ada kode produk untuk mode ${algorithmName}. Buat kode atau gunakan Generate 5x Batch.`;
    container.replaceChildren(empty);
    return;
  }

  const topItems = analysis.frequencies.slice(0, MAX_FREQUENCY_BARS);
  const peakPercentage = topItems[0]?.percentage || 1;
  const fragment = document.createDocumentFragment();

  const summary = document.createElement("p");
  summary.className = "freq-summary";
  summary.textContent = `Mode: ${algorithmName} · Total: ${analysis.totalChars} karakter · Simbol unik: ${analysis.uniqueChars} · Menampilkan ${topItems.length} tertinggi`;
  fragment.appendChild(summary);

  for (const entry of topItems) {
    const row = document.createElement("div");
    row.className = "freq-row";

    const label = document.createElement("span");
    label.className = "freq-row__char";
    label.textContent = entry.label;

    const track = document.createElement("div");
    track.className = "freq-row__track";

    const bar = document.createElement("div");
    bar.className = "freq-row__bar";
    const widthPercent = Math.max(4, Math.round((entry.percentage / peakPercentage) * 100));
    bar.style.width = `${widthPercent}%`;

    const stat = document.createElement("span");
    stat.className = "freq-row__stat";
    stat.textContent = `${entry.count} (${entry.percentage.toFixed(1)}%)`;

    track.appendChild(bar);
    row.append(label, track, stat);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender hasil simulasi Caesar Brute Force 26 shift.
 *
 * @param {HTMLElement|null} container Kontainer output brute force.
 * @param {object|null} result Hasil `runCaesarBruteForce`.
 * @param {string} sourceAlgorithm Algoritma kode yang diuji.
 */
export function renderBruteForceOutput(container, result, sourceAlgorithm) {
  if (!container) {
    return;
  }

  if (!result) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent =
      "Belum dijalankan. Buat minimal 1 kode produk (disarankan mode Caesar) lalu klik Jalankan Brute Force.";
    container.replaceChildren(empty);
    return;
  }

  const fragment = document.createDocumentFragment();
  const summary = document.createElement("p");
  summary.className = "bf-summary";
  summary.textContent =
    sourceAlgorithm === "caesar"
      ? `Selesai 26 shift dalam ${result.durationMs.toFixed(2)} ms · Kandidat terbaca terbaik: Shift +${result.bestShift}`
      : `Selesai 26 shift dalam ${result.durationMs.toFixed(2)} ms · Sumber adalah ${sourceAlgorithm} sehingga seluruh shift gagal memulihkan JSON produk`;
  fragment.appendChild(summary);

  const list = document.createElement("div");
  list.className = "bf-list";

  for (const candidate of result.candidates) {
    const row = document.createElement("div");
    row.className = candidate.isRecommended ? "bf-row bf-row--recommended" : "bf-row";

    const shiftCol = document.createElement("span");
    shiftCol.className = "bf-row__shift";
    shiftCol.textContent = `Shift ${String(candidate.shift).padStart(2, "0")}`;

    const textCol = document.createElement("code");
    textCol.className = "bf-row__text";
    textCol.textContent = candidate.plaintext;

    const scoreCol = document.createElement("span");
    scoreCol.className = "bf-row__score";
    scoreCol.textContent = candidate.isRecommended
      ? `Skor ${candidate.score} [Terbaik]`
      : `Skor ${candidate.score}`;

    row.append(shiftCol, textCol, scoreCol);
    list.appendChild(row);
  }

  fragment.appendChild(list);
  container.replaceChildren(fragment);
}

/**
 * Merender alert Format Leakage di tab Audit Keamanan Cipher.
 *
 * @param {HTMLElement|null} alertEl Elemen alert.
 * @param {{ hasLeak: boolean, summary: string }} report Laporan kebocoran format.
 */
export function renderLeakAlert(alertEl, report) {
  if (!alertEl) {
    return;
  }
  alertEl.className = report.hasLeak
    ? "notice-banner notice-banner--danger"
    : "notice-banner notice-banner--ok";
  alertEl.textContent = report.summary;
}

/**
 * Merender hasil pengujian cepat di tab Audit Keamanan Cipher.
 *
 * @param {HTMLElement|null} container Kontainer hasil uji Lab.
 * @param {object|null} result Hasil verifikasi.
 */
export function renderLabVerifyResult(container, result) {
  if (!container) {
    return;
  }

  if (!result) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent = "Klik Uji ke Mesin Verifikasi untuk melihat respons Integrity Guard.";
    container.replaceChildren(empty);
    return;
  }

  const card = document.createElement("div");
  card.className = `lab-result-box lab-result-box--${statusTone(result.status)}`;

  const head = document.createElement("div");
  head.className = "lab-result-box__head";

  const badge = document.createElement("span");
  badge.className = `status-badge status-badge--${statusTone(result.status)}`;
  badge.textContent = result.status;

  const title = document.createElement("strong");
  title.textContent = result.product
    ? `${result.product.name} (${result.product.serial})`
    : "Verifikasi Ditolak";

  head.append(badge, title);

  const reason = document.createElement("p");
  reason.className = "lab-result-box__reason";
  reason.textContent = result.reason;

  card.append(head, reason);

  if (result.educationalWarning) {
    const warn = document.createElement("p");
    warn.className = "lab-result-box__warn";
    warn.textContent = result.educationalWarning;
    card.appendChild(warn);
  }

  container.replaceChildren(card);
}

/**
 * Merender Kartu Sertifikat Hasil Verifikasi, tombol cetak (khusus AUTHENTIC),
 * dan kotak pelaporan penjual (khusus status ancaman) pada Portal Pembeli secara null-safe.
 *
 * @param {{
 *   card: HTMLElement|null,
 *   badge: HTMLElement|null,
 *   title: HTMLElement|null,
 *   reason: HTMLElement|null,
 *   fields: HTMLElement|null,
 *   note: HTMLElement|null,
 *   printBtn: HTMLElement|null,
 *   sellerReportBox: HTMLElement|null
 * }} targets Elemen sertifikat Pembeli.
 * @param {object|null} result Hasil verifikasi produk.
 */
export function renderBuyerCertificate(targets, result) {
  if (!targets.card || !targets.badge || !targets.title || !targets.reason || !targets.fields || !targets.note) {
    return;
  }

  if (!result) {
    targets.card.className = "certificate-card certificate-card--idle";
    targets.badge.className = "status-badge status-badge--neutral";
    targets.badge.textContent = "MENUNGGU KODE";
    targets.title.textContent = "Siap Memverifikasi Produk";
    targets.reason.textContent =
      "Tempelkan kode label tag (DYN::, VIG::, atau CSR::) lalu klik Verifikasi Keaslian.";
    targets.fields.replaceChildren();
    targets.note.textContent = "";
    targets.note.className = "certificate-note is-hidden";
    if (targets.printBtn) {
      targets.printBtn.classList.add("is-hidden");
    }
    if (targets.sellerReportBox) {
      targets.sellerReportBox.classList.add("is-hidden");
    }
    return;
  }

  const tone = statusTone(result.status);
  targets.card.className = `certificate-card certificate-card--${tone}`;
  targets.badge.className = `status-badge status-badge--${tone}`;
  targets.badge.textContent = result.status;

  const titleMap = {
    AUTHENTIC: "Produk Asli Terverifikasi",
    CLONED_CODE: "Peringatan: Kode Pernah Diklaim (Indikasi Kloning)",
    TAMPERED_CODE: "Peringatan: Kode Produk Rusak / Dimodifikasi",
    INVALID_KEY: "Otentikasi Gagal: Kunci Brand Tidak Cocok",
    REVOKED_CODE: "Peringatan: Produk Ditarik Pabrik / Dilaporkan Hilang",
    INVALID_FORMAT: "Format Kode Tag Tidak Valid"
  };

  targets.title.textContent = titleMap[result.status] || "Hasil Verifikasi";
  targets.reason.textContent = result.reason;

  if (result.product) {
    const rows = [
      ["Nama Produk", result.product.name],
      ["Kategori", result.product.category],
      ["Nomor Seri", result.product.serial],
      ["Batch Produksi", result.product.batch],
      ["Harga Resmi", result.product.price],
      ["Mode Cipher", result.algorithm || "-"]
    ];

    if (result.status === "AUTHENTIC" && result.claimedAt) {
      rows.push(["Waktu Klaim", formatDateTime(result.claimedAt)]);
    } else if (result.status === "CLONED_CODE" && result.firstClaimedAt) {
      rows.push(["Waktu Klaim Pertama", formatDateTime(result.firstClaimedAt)]);
    }

    const fragment = document.createDocumentFragment();
    for (const [label, value] of rows) {
      const row = document.createElement("div");
      row.className = "cert-field-row";

      const dt = document.createElement("dt");
      dt.textContent = label;

      const dd = document.createElement("dd");
      dd.textContent = value;

      row.append(dt, dd);
      fragment.appendChild(row);
    }
    targets.fields.replaceChildren(fragment);
  } else {
    targets.fields.replaceChildren();
  }

  if (result.educationalWarning) {
    targets.note.textContent = result.educationalWarning;
    targets.note.className = "certificate-note";
  } else {
    targets.note.textContent = "";
    targets.note.className = "certificate-note is-hidden";
  }

  if (targets.printBtn) {
    targets.printBtn.classList.toggle("is-hidden", result.status !== "AUTHENTIC");
  }

  if (targets.sellerReportBox) {
    const showReport = INCIDENT_STATUSES.has(result.status);
    targets.sellerReportBox.classList.toggle("is-hidden", !showReport);
  }
}

/**
 * Merender daftar riwayat pengecekan sesi pada Portal Pembeli.
 *
 * @param {HTMLElement|null} container Kontainer riwayat.
 * @param {Array<{ status: string, summary: string, checkedAt: number }>} history Daftar riwayat.
 */
export function renderBuyerHistory(container, history) {
  if (!container) {
    return;
  }

  if (!history || history.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent = "Belum ada riwayat verifikasi pada sesi ini.";
    container.replaceChildren(empty);
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...history].reverse();

  for (const item of recentFirst) {
    const row = document.createElement("div");
    row.className = "history-row";

    const badge = document.createElement("span");
    badge.className = `status-badge status-badge--${statusTone(item.status)}`;
    badge.textContent = item.status;

    const text = document.createElement("span");
    text.className = "history-row__summary";
    text.textContent = item.summary;

    const time = document.createElement("span");
    time.className = "history-row__time mono";
    time.textContent = formatTime(item.checkedAt);

    row.append(badge, text, time);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender daftar "Koleksi Barang Asli Saya" pada Portal Pembeli secara null-safe.
 *
 * @param {HTMLElement|null} container Elemen `[data-js="buyer-collection-list"]`.
 * @param {object[]} items Daftar produk asli milik pembeli.
 */
export function renderBuyerCollections(container, items) {
  if (!container) {
    return;
  }

  if (!items || items.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent =
      "Belum ada barang asli tersimpan pada akun ini. Verifikasi kode sah untuk menambahkan ke koleksi.";
    container.replaceChildren(empty);
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...items].reverse();

  for (const item of recentFirst) {
    const card = document.createElement("div");
    card.className = "collection-item";

    const top = document.createElement("div");
    top.className = "collection-item__top";

    const title = document.createElement("strong");
    title.textContent = item.name;

    const badge = document.createElement("span");
    badge.className = "status-badge status-badge--ok";
    badge.textContent = item.category;

    top.append(title, badge);

    const meta = document.createElement("p");
    meta.className = "collection-item__meta mono";
    meta.textContent = `Seri: ${item.serial} · Batch: ${item.batch} · ${item.price} · Diklaim: ${formatDateTime(item.claimedAt)}`;

    card.append(top, meta);
    fragment.appendChild(card);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender daftar produk simulasi e-commerce pada Portal Pembeli secara null-safe dan bebas XSS.
 *
 * @param {HTMLElement|null} container Elemen `[data-js="buyer-shop-grid"]`.
 * @param {object[]} listings Daftar produk hasil `buildBuyerMarketplaceListings`.
 * @param {string} [selectedListingId=""] ID listing yang terakhir dipilih pembeli.
 */
export function renderBuyerMarketplace(container, listings, selectedListingId = "") {
  if (!container) {
    return;
  }

  if (!listings || listings.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-placeholder";
    empty.textContent = "Tidak ada produk pada kategori ini.";
    container.replaceChildren(empty);
    return;
  }

  const fragment = document.createDocumentFragment();

  for (const item of listings) {
    const card = document.createElement("article");
    card.className =
      item.listingId === selectedListingId ? "shop-card shop-card--selected" : "shop-card";

    const visual = document.createElement("div");
    visual.className = "shop-card__visual";

    const mediaBox = document.createElement("div");
    mediaBox.className = "shop-card__media";

    if (item.imageUrl) {
      const img = document.createElement("img");
      img.className = "shop-card__img";
      img.src = item.imageUrl;
      img.alt = item.title;
      img.loading = "lazy";
      img.addEventListener("error", () => {
        const fallback = document.createElement("span");
        fallback.className = "shop-card__icon";
        fallback.setAttribute("aria-hidden", "true");
        fallback.appendChild(createCategorySvgIcon(item.category));
        mediaBox.replaceChildren(fallback);
      });
      mediaBox.appendChild(img);
    } else {
      const iconWrap = document.createElement("span");
      iconWrap.className = "shop-card__icon";
      iconWrap.setAttribute("aria-hidden", "true");
      iconWrap.appendChild(createCategorySvgIcon(item.category));
      mediaBox.appendChild(iconWrap);
    }

    const badgeGroup = document.createElement("div");
    badgeGroup.className = "shop-card__badges";

    const catPill = document.createElement("span");
    catPill.className = "status-badge status-badge--neutral";
    catPill.textContent = item.category;

    const storeBadge = document.createElement("span");
    storeBadge.className = `status-badge status-badge--${item.badgeTone || "info"}`;
    storeBadge.textContent = item.storeBadge;

    badgeGroup.append(catPill, storeBadge);
    visual.append(mediaBox, badgeGroup);

    const body = document.createElement("div");
    body.className = "shop-card__body";

    const title = document.createElement("h3");
    title.className = "shop-card__title";
    title.textContent = item.title;

    const storeMeta = document.createElement("p");
    storeMeta.className = "shop-card__store";
    storeMeta.textContent = `${item.storeName} · ★ ${item.rating} · ${item.soldLabel}`;

    const priceRow = document.createElement("div");
    priceRow.className = "shop-card__price-row";

    const price = document.createElement("strong");
    price.className = "shop-card__price mono";
    price.textContent = item.displayPrice;
    priceRow.appendChild(price);

    if (item.originalPrice) {
      const strike = document.createElement("span");
      strike.className = "shop-price-strike mono";
      strike.textContent = item.originalPrice;
      priceRow.appendChild(strike);
    }

    const desc = document.createElement("p");
    desc.className = "shop-card__desc";
    desc.textContent = item.description;

    body.append(title, storeMeta, priceRow, desc);

    const actions = document.createElement("div");
    actions.className = "shop-card__actions";

    const detailBtn = document.createElement("button");
    detailBtn.type = "button";
    detailBtn.className = "btn btn--primary btn--sm";
    detailBtn.setAttribute("data-shop-detail-id", item.listingId);
    detailBtn.textContent = "Lihat Detail Produk";

    actions.appendChild(detailBtn);

    card.append(visual, body, actions);
    fragment.appendChild(card);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender isi modal Detail Produk e-commerce beserta kode produk pada deskripsi untuk disalin pembeli.
 *
 * @param {object} targets Referensi elemen modal detail produk.
 * @param {object|null} listing Data listing terpilih atau null untuk menutup modal.
 */
export function renderBuyerProductDetail(targets, listing) {
  if (!targets.modal) {
    return;
  }

  if (!listing) {
    targets.modal.classList.add("is-hidden");
    return;
  }

  if (targets.img) {
    targets.img.src = listing.imageUrl || "";
    targets.img.alt = listing.title || "Produk";
  }
  if (targets.category) {
    targets.category.textContent = listing.category;
  }
  if (targets.storeBadge) {
    targets.storeBadge.className = `status-badge status-badge--${listing.badgeTone || "info"}`;
    targets.storeBadge.textContent = listing.storeBadge;
  }
  if (targets.title) {
    targets.title.textContent = listing.title;
  }
  if (targets.storeMeta) {
    targets.storeMeta.textContent = `Toko: ${listing.storeName} · ★ ${listing.rating} · ${listing.soldLabel}`;
  }
  if (targets.price) {
    targets.price.textContent = listing.displayPrice;
  }
  if (targets.priceStrike) {
    if (listing.originalPrice) {
      targets.priceStrike.textContent = listing.originalPrice;
      targets.priceStrike.classList.remove("is-hidden");
    } else {
      targets.priceStrike.textContent = "";
      targets.priceStrike.classList.add("is-hidden");
    }
  }
  if (targets.desc) {
    targets.desc.textContent = listing.description;
  }
  if (targets.tagCode) {
    targets.tagCode.textContent = listing.tagCode;
  }
  if (targets.copyFeedback) {
    targets.copyFeedback.textContent = "";
  }

  targets.modal.classList.remove("is-hidden");
}

function createCategorySvgIcon(category) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");

  const paths = [];
  if (category === "Sepatu") {
    paths.push("M3 15.5V18h18v-2.2a2.5 2.5 0 0 0-1.9-2.4l-4.6-1.2-2.7-4.2L8.5 9.5 6 8.5 3 13.5v2z");
  } else if (category === "Tas") {
    paths.push("M6 8h12l1 12H5L6 8z", "M9 8V6a3 3 0 0 1 6 0v2");
  } else if (category === "Jam Tangan") {
    paths.push("M9 3h6l.7 3.2A5.5 5.5 0 0 1 17.5 12a5.5 5.5 0 0 1-1.8 5.8L15 21H9l-.7-3.2A5.5 5.5 0 0 1 6.5 12a5.5 5.5 0 0 1 1.8-5.8L9 3z", "M12 9.5V12l1.8 1.2");
  } else {
    paths.push("M12 3l2.6 5.3L20.5 9l-4.2 4.1 1 5.9-5.3-2.8L6.7 19l1-5.9L3.5 9l5.9-.7L12 3z");
  }

  for (const d of paths) {
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

function statusTone(status) {
  switch (status) {
    case "AUTHENTIC":
      return "ok";
    case "CLONED_CODE":
      return "warn";
    case "TAMPERED_CODE":
    case "INVALID_KEY":
    case "REVOKED_CODE":
    case "INVALID_FORMAT":
      return "danger";
    default:
      return "neutral";
  }
}

function truncateText(text, maxLength) {
  const source = String(text ?? "");
  if (source.length <= maxLength) {
    return source;
  }
  return `${source.slice(0, maxLength)}...`;
}

function formatDateTime(epochMs) {
  if (!Number.isFinite(epochMs)) {
    return "-";
  }
  return new Date(epochMs).toLocaleString("id-ID", {
    dateStyle: "medium",
    timeStyle: "medium"
  });
}

function formatTime(epochMs) {
  if (!Number.isFinite(epochMs)) {
    return "--:--:--";
  }
  return new Date(epochMs).toLocaleTimeString("id-ID", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}
