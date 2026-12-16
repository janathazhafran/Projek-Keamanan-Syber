/**
 * @fileoverview Lapisan rendering UI yang bebas XSS: seluruh data pengguna, ciphertext,
 * log sniffer, alert, dan balasan Bot wajib dirender menggunakan `textContent` dan node DOM.
 */

const MAX_FREQUENCY_BARS = 18;

/**
 * Merender pesan ke kotak riwayat percakapan klien.
 *
 * @param {HTMLElement} container Elemen `[data-js="chat-history"]`.
 * @param {Array<{
 *   sender: "CLIENT"|"BOT"|"SYSTEM",
 *   text: string,
 *   algorithm?: string,
 *   status?: string,
 *   timestamp?: number
 * }>} entries Daftar item percakapan.
 */
export function renderChatHistory(container, entries) {
  if (!entries || entries.length === 0) {
    renderEmptyPlaceholder(
      container,
      "Belum ada percakapan. Ketik pesan atau gunakan tombol perintah cepat."
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const entry of entries) {
    const item = document.createElement("article");
    item.className = `chat-entry chat-entry--${entry.sender.toLowerCase()}`;

    const header = document.createElement("div");
    header.className = "chat-entry__meta";

    const roleSpan = document.createElement("span");
    roleSpan.className = "chat-entry__role";
    roleSpan.textContent =
      entry.sender === "CLIENT"
        ? "Klien"
        : entry.sender === "BOT"
          ? "Security Bot"
          : "Sistem";

    const timeSpan = document.createElement("span");
    timeSpan.className = "chat-entry__time";
    const metaParts = [formatTime(entry.timestamp)];
    if (entry.algorithm) {
      metaParts.push(entry.algorithm);
    }
    if (entry.status) {
      metaParts.push(entry.status);
    }
    timeSpan.textContent = metaParts.join(" · ");

    const body = document.createElement("pre");
    body.className = "chat-entry__body";
    body.textContent = entry.text;

    header.append(roleSpan, timeSpan);
    item.append(header, body);
    fragment.appendChild(item);
  }

  container.replaceChildren(fragment);
  container.scrollTop = container.scrollHeight;
}

/**
 * Merender daftar paket yang tertangkap oleh Live MITM Sniffer.
 *
 * @param {HTMLElement} container Elemen `[data-js="sniffer-log"]`.
 * @param {Array<object>} packets Daftar envelope paket.
 */
export function renderSnifferLog(container, packets) {
  if (!packets || packets.length === 0) {
    renderEmptyPlaceholder(container, "Menunggu lalu lintas terenkripsi pada kanal...");
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...packets].reverse();

  for (const packet of recentFirst) {
    const row = document.createElement("article");
    row.className = "sniffer-item";
    if (packet.tampered) {
      row.classList.add("sniffer-item--tampered");
    }
    if (packet.replayed) {
      row.classList.add("sniffer-item--replayed");
    }

    const meta = document.createElement("div");
    meta.className = "sniffer-item__meta";

    const title = document.createElement("strong");
    const directionLabel = packet.direction === "CLIENT_TO_BOT" ? "CLIENT -> BOT" : "BOT -> CLIENT";
    title.textContent = `${packet.packetId} · ${directionLabel} · ${packet.algorithm}`;

    const badge = document.createElement("span");
    badge.className = `status-pill status-pill--${normalizeStatusClass(packet.status)}`;
    badge.textContent = packet.status;

    const payload = document.createElement("code");
    payload.className = "sniffer-item__payload";
    payload.textContent = packet.ciphertext;

    meta.append(title, badge);
    row.append(meta, payload);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender grafik batang horizontal distribusi frekuensi karakter ciphertext.
 *
 * @param {HTMLElement} container Elemen `[data-js="freq-chart-container"]`.
 * @param {{
 *   totalChars: number,
 *   uniqueChars: number,
 *   entropyBits: number,
 *   frequencies: Array<{ char: string, label: string, count: number, percentage: number }>
 * }} analysis Hasil `analyzeCiphertextTraffic`.
 */
export function renderFrequencyChart(container, analysis, algorithmName = "") {
  if (!analysis || analysis.totalChars === 0) {
    const scope = algorithmName ? ` untuk mode ${algorithmName}` : "";
    renderEmptyPlaceholder(
      container,
      `Belum ada ciphertext${scope} untuk dianalisis. Kirim pesan atau gunakan tombol 5x Sampel.`
    );
    return;
  }

  const topItems = analysis.frequencies.slice(0, MAX_FREQUENCY_BARS);
  const peakPercentage = topItems[0]?.percentage || 1;
  const fragment = document.createDocumentFragment();

  const summaryLine = document.createElement("p");
  summaryLine.className = "freq-summary";
  const modePrefix = algorithmName ? `Mode: ${algorithmName} · ` : "";
  summaryLine.textContent = `${modePrefix}Total: ${analysis.totalChars} karakter · Simbol unik: ${analysis.uniqueChars} · Menampilkan ${topItems.length} tertinggi`;
  fragment.appendChild(summaryLine);

  for (const entry of topItems) {
    const row = document.createElement("div");
    row.className = "freq-row";

    const charLabel = document.createElement("span");
    charLabel.className = "freq-row__char";
    charLabel.textContent = entry.label;

    const track = document.createElement("div");
    track.className = "freq-row__track";

    const bar = document.createElement("div");
    bar.className = "freq-row__bar";
    const relativeWidth = Math.max(4, Math.round((entry.percentage / peakPercentage) * 100));
    bar.style.width = `${relativeWidth}%`;

    const stat = document.createElement("span");
    stat.className = "freq-row__stat";
    stat.textContent = `${entry.count} (${entry.percentage.toFixed(1)}%)`;

    track.appendChild(bar);
    row.append(charLabel, track, stat);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Merender hasil simulasi brute force 26 shift Caesar Cipher.
 *
 * @param {HTMLElement} container Elemen `[data-js="bruteforce-output"]`.
 * @param {{
 *   durationMs: number,
 *   bestShift: number,
 *   bestCandidate: string,
 *   candidates: Array<{ shift: number, plaintext: string, score: number, isRecommended: boolean }>
 * } | null} result Hasil `runCaesarBruteForce`.
 * @param {string} [sourceAlgorithm="caesar"] Algoritma paket yang diuji.
 */
export function renderBruteForceOutput(container, result, sourceAlgorithm = "caesar") {
  if (!result) {
    renderEmptyPlaceholder(
      container,
      "Belum dijalankan. Kirim paket terlebih dahulu lalu klik Brute Force 26 Shift."
    );
    return;
  }

  const fragment = document.createDocumentFragment();

  const summary = document.createElement("div");
  summary.className = "bf-summary";
  const algoNote =
    sourceAlgorithm === "caesar"
      ? `Kandidat terbaik: Shift +${result.bestShift}`
      : `Mode sumber "${sourceAlgorithm}" bukan Caesar — seluruh 26 shift gagal memulihkan plaintext utuh`;
  summary.textContent = `Selesai 26 shift dalam ${result.durationMs.toFixed(2)} ms · ${algoNote}`;
  fragment.appendChild(summary);

  const list = document.createElement("div");
  list.className = "bf-list";

  for (const candidate of result.candidates) {
    const row = document.createElement("div");
    row.className = candidate.isRecommended ? "bf-row bf-row--recommended" : "bf-row";

    const shiftLabel = document.createElement("span");
    shiftLabel.className = "bf-row__shift";
    shiftLabel.textContent = `Shift ${String(candidate.shift).padStart(2, "0")}`;

    const preview = document.createElement("code");
    preview.className = "bf-row__text";
    preview.textContent = candidate.plaintext;

    const scoreLabel = document.createElement("span");
    scoreLabel.className = "bf-row__score";
    scoreLabel.textContent = candidate.isRecommended
      ? `Skor ${candidate.score} ★`
      : `Skor ${candidate.score}`;

    row.append(shiftLabel, preview, scoreLabel);
    list.appendChild(row);
  }

  fragment.appendChild(list);
  container.replaceChildren(fragment);
}

/**
 * Merender log audit keamanan di Panel 3 (Bot Security Log).
 *
 * @param {HTMLElement} container Elemen `[data-js="bot-log"]`.
 * @param {Array<{ status: string, packetId?: string, message: string, timestamp: number }>} entries Daftar event Bot.
 */
export function renderBotLog(container, entries) {
  if (!entries || entries.length === 0) {
    renderEmptyPlaceholder(container, "Belum ada verifikasi paket di sisi Security Bot.");
    return;
  }

  const fragment = document.createDocumentFragment();
  const recentFirst = [...entries].reverse();

  for (const entry of recentFirst) {
    const row = document.createElement("article");
    row.className = `bot-log-item bot-log-item--${normalizeStatusClass(entry.status)}`;

    const meta = document.createElement("div");
    meta.className = "bot-log-item__meta";

    const statusTag = document.createElement("strong");
    statusTag.textContent = entry.packetId ? `${entry.packetId} · ${entry.status}` : entry.status;

    const timeText = document.createElement("span");
    timeText.textContent = formatTime(entry.timestamp);

    const detail = document.createElement("p");
    detail.className = "bot-log-item__detail";
    detail.textContent = entry.message;

    meta.append(statusTag, timeText);
    row.append(meta, detail);
    fragment.appendChild(row);
  }

  container.replaceChildren(fragment);
}

/**
 * Memperbarui badge status keamanan utama Bot pada Panel 3.
 *
 * @param {HTMLElement} badgeElement Elemen `[data-js="bot-security-badge"]`.
 * @param {string} status Status keamanan (`VERIFIED`, `INVALID_KEY`, `TAMPERED_PACKET`, `REPLAY_ATTACK`, atau `IDLE`).
 */
export function renderSecurityBadge(badgeElement, status) {
  const normalized = String(status || "IDLE");
  badgeElement.className = `security-badge security-badge--${normalizeStatusClass(normalized)}`;
  badgeElement.textContent = normalized;
}

/**
 * Memperbarui peringatan kebocoran format (Format Leakage) di Panel Sniffer.
 *
 * @param {HTMLElement} alertElement Elemen `[data-js="sniffer-leak-alert"]`.
 * @param {{ hasLeak: boolean, summary: string }} leakReport Laporan dari `detectFormatLeakage`.
 */
export function renderLeakAlert(alertElement, leakReport) {
  alertElement.className = leakReport.hasLeak
    ? "leak-alert leak-alert--danger"
    : "leak-alert leak-alert--safe";
  alertElement.textContent = leakReport.summary;
}

/**
 * Memperbarui teks pesan validasi kunci/input pada Panel 1.
 *
 * @param {HTMLElement} target Elemen `[data-js="client-key-validation"]`.
 * @param {boolean} isValid True jika valid.
 * @param {string} message Teks status validasi.
 */
export function renderValidationNotice(target, isValid, message) {
  target.className = isValid
    ? "validation-msg validation-msg--ok"
    : "validation-msg validation-msg--error";
  target.textContent = message;
}

/**
 * Memperbarui elemen pratinjau isi `localStorage`.
 *
 * @param {HTMLElement} target Elemen `[data-js="storage-preview"]`.
 * @param {string} content Teks JSON atau status storage.
 */
export function renderStoragePreview(target, content) {
  target.textContent = content;
}

function renderEmptyPlaceholder(container, message) {
  const placeholder = document.createElement("p");
  placeholder.className = "empty-placeholder";
  placeholder.textContent = message;
  container.replaceChildren(placeholder);
}

function normalizeStatusClass(status) {
  return String(status || "idle")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-");
}

function formatTime(timestamp) {
  if (!Number.isFinite(timestamp)) {
    return "--:--:--";
  }
  return new Date(timestamp).toLocaleTimeString("id-ID", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}
