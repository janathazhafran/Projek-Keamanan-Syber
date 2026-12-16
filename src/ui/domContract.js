/**
 * @fileoverview Kontrak terpusat seluruh atribut `data-js="..."` agar lapisan HTML/CSS
 * dapat dimodifikasi bebas tanpa memutus binding JavaScript.
 */

export const DOM_SELECTORS = Object.freeze({
  // Panel 1: User Client
  cipherSelect: "cipher-select",
  clientKeyInput: "client-key-input",
  clientKeyValidation: "client-key-validation",
  chatInput: "chat-input",
  charCounter: "char-counter",
  btnSend: "btn-send",
  btnSample5x: "btn-sample-5x",
  quickCmdContainer: "quick-cmd-container",
  chatHistory: "chat-history",

  // Panel 2: Live MITM Sniffer & Attack Lab
  interceptToggle: "intercept-toggle",
  snifferStatus: "sniffer-status",
  snifferPayloadInput: "sniffer-payload-input",
  btnTamperHint: "btn-tamper-hint",
  btnForwardPacket: "btn-forward-packet",
  btnReplayPacket: "btn-replay-packet",
  snifferLeakAlert: "sniffer-leak-alert",
  snifferLog: "sniffer-log",
  btnRunFreq: "btn-run-freq",
  freqChartContainer: "freq-chart-container",
  entropyValue: "entropy-value",
  avalancheValue: "avalanche-value",
  btnRunBruteforce: "btn-run-bruteforce",
  bruteforceOutput: "bruteforce-output",

  // Panel 3: Security Bot & Encrypted Storage
  botKeyInput: "bot-key-input",
  btnSyncKeys: "btn-sync-keys",
  botSecurityBadge: "bot-security-badge",
  botLog: "bot-log",
  btnInspectStorage: "btn-inspect-storage",
  storagePreview: "storage-preview",
  btnExportJson: "btn-export-json",
  btnImportJson: "btn-import-json",
  importFileInput: "import-file-input",
  btnClearStorage: "btn-clear-storage"
});

/**
 * Mengambil seluruh elemen DOM yang diwajibkan oleh kontrak `data-js`.
 * Melempar Error deskriptif jika ada atribut yang hilang di HTML.
 *
 * @param {ParentNode} [root=document] Node akar tempat pencarian elemen.
 * @returns {Record<keyof typeof DOM_SELECTORS, HTMLElement>} Peta referensi elemen DOM.
 */
export function resolveDomElements(root = document) {
  const elements = {};
  const missingKeys = [];

  for (const [propertyName, dataJsValue] of Object.entries(DOM_SELECTORS)) {
    const found = root.querySelector(`[data-js="${dataJsValue}"]`);
    if (!found) {
      missingKeys.push(dataJsValue);
    } else {
      elements[propertyName] = found;
    }
  }

  if (missingKeys.length > 0) {
    throw new Error(
      `Kontrak DOM tidak lengkap. Atribut data-js hilang: ${missingKeys.join(", ")}`
    );
  }

  return elements;
}
