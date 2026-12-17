/**
 * @fileoverview Lapisan rendering DOM VeriSeal yang aman dari XSS: seluruh data produk,
 * kode tag terenkripsi, log, dan pesan error dirender secara eksklusif lewat `textContent`.
 */

const MAX_FREQUENCY_BARS = 18;

/**
 * Memperbarui pesan validasi teks dengan status visual ok/error.
 *
 * @param {HTMLElement} target Elemen target pesan.
 * @param {boolean} isValid True jika valid.
 * @param {string} message Isi pesan.
 */
export function renderValidationMessage(target, isValid, message) {
  target.className = isValid
    ? "validation-msg validation-msg--ok"
    : "validation-msg validation-msg--error";
  target.textContent = message;
}

/**
 * Merender kartu pratinjau tag produk pada Admin Tab 1.
 *
 * @param {{
 *   summaryEl: HTMLElement,
 *   codeEl: HTMLElement,
 *   avalancheEl: HTMLElement,
 *   copyBtn: HTMLButtonElement
 * }} targets Elemen kartu tag.
 * @param {object|null} record Record produk terbaru.
 * @param {string} avalancheText Teks ringkasan avalanche.
 */
export function renderGeneratedTagCard(targets, record, avalancheText) {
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
 * Merender tabel katalog produk dan status klaim pada Admin Tab 2.
 *
 * @param {HTMLElement} tbody Elemen `<tbody>` tabel katalog.
 * @param {HTMLElement} countBadge Elemen badge jumlah produk.
 * @param {object[]} products Daftar produk terdaftar.
 */
export function renderCatalogTable(tbody, countBadge, products) {
  countBadge.textContent = `${products.length} Produk`;

  if (!products || products.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "table-empty-cell";
    td.textContent = "Belum ada produk terdaftar di registry.";
    tr.appendChild(td);
    tbody.replaceChildren(tr);
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...products].reverse();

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

    const tdAlgo = document.createElement("td");
    const algoBadge = document.createElement("span");
    algoBadge.className = "status-badge status-badge--info";
    algoBadge.textContent = item.algorithm;
    tdAlgo.appendChild(algoBadge);

    const tdCode = document.createElement("td");
    const codeSnippet = document.createElement("code");
    codeSnippet.className = "code-snippet";
    codeSnippet.textContent = truncateText(item.code, 42);
    tdCode.appendChild(codeSnippet);

    const tdStatus = document.createElement("td");
    const statusBadge = document.createElement("span");
    if (item.claimedAt !== null) {
      statusBadge.className = "status-badge status-badge--warn";
      statusBadge.textContent = "SUDAH DIKLAIM";
    } else {
      statusBadge.className = "status-badge status-badge--ok";
      statusBadge.textContent = "BELUM DIKLAIM";
    }
    tdStatus.appendChild(statusBadge);

    const tdAction = document.createElement("td");
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn--secondary btn--sm";
    copyBtn.setAttribute("data-copy-code", item.code);
    copyBtn.textContent = "Salin Kode";
    tdAction.appendChild(copyBtn);

    tr.append(tdSerial, tdName, tdAlgo, tdCode, tdStatus, tdAction);
    fragment.appendChild(tr);
  }

  tbody.replaceChildren(fragment);
}

/**
 * Merender grafik batang distribusi frekuensi karakter di Lab Uji Serangan.
 *
 * @param {HTMLElement} container Kontainer chart frekuensi.
 * @param {{
 *   totalChars: number,
 *   uniqueChars: number,
 *   frequencies: Array<{ char: string, label: string, count: number, percentage: number }>
 * }} analysis Hasil `analyzeCiphertextTraffic`.
 * @param {string} algorithmName Nama algoritma yang sedang dianalisis.
 */
export function renderFrequencyChart(container, analysis, algorithmName) {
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
 * Merender hasil simulasi Caesar Brute Force 26 shift di Lab Uji Serangan.
 *
 * @param {HTMLElement} container Kontainer output brute force.
 * @param {object|null} result Hasil `runCaesarBruteForce`.
 * @param {string} sourceAlgorithm Algoritma kode yang diuji.
 */
export function renderBruteForceOutput(container, result, sourceAlgorithm) {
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
 * Merender alert Format Leakage di Lab Uji Serangan.
 *
 * @param {HTMLElement} alertEl Elemen alert.
 * @param {{ hasLeak: boolean, summary: string }} report Laporan kebocoran format.
 */
export function renderLeakAlert(alertEl, report) {
  alertEl.className = report.hasLeak
    ? "notice-banner notice-banner--danger"
    : "notice-banner notice-banner--ok";
  alertEl.textContent = report.summary;
}

/**
 * Merender hasil pengujian cepat di Lab Uji Serangan.
 *
 * @param {HTMLElement} container Kontainer hasil uji Lab.
 * @param {object|null} result Hasil `integrityGuard.verifyProductCode`.
 */
export function renderLabVerifyResult(container, result) {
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
 * Merender Kartu Sertifikat Hasil Verifikasi pada Portal Pembeli.
 *
 * @param {{
 *   card: HTMLElement,
 *   badge: HTMLElement,
 *   title: HTMLElement,
 *   reason: HTMLElement,
 *   fields: HTMLElement,
 *   note: HTMLElement
 * }} targets Elemen sertifikat Pembeli.
 * @param {object|null} result Hasil verifikasi produk.
 */
export function renderBuyerCertificate(targets, result) {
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
}

/**
 * Merender daftar riwayat pengecekan sesi pada Portal Pembeli.
 *
 * @param {HTMLElement} container Kontainer riwayat.
 * @param {Array<{ status: string, summary: string, checkedAt: number }>} history Daftar riwayat.
 */
export function renderBuyerHistory(container, history) {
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

function statusTone(status) {
  switch (status) {
    case "AUTHENTIC":
      return "ok";
    case "CLONED_CODE":
      return "warn";
    case "TAMPERED_CODE":
    case "INVALID_KEY":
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
