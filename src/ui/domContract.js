/**
 * @fileoverview Kontrak terpusat seluruh atribut `data-js="..."` untuk VeriSeal
 * agar struktur UI terpisah bersih dari pengikatan logika JavaScript.
 */

export const DOM_SELECTORS = Object.freeze({
  // Header Global
  globalHeader: "global-header",
  headerRoleBadge: "header-role-badge",
  headerCipherStatus: "header-cipher-status",
  btnLogout: "btn-logout",

  // View 1: Gerbang Login
  viewLogin: "view-login",
  loginForm: "login-form",
  loginUsername: "login-username",
  loginPassword: "login-password",
  loginError: "login-error",
  btnFillAdmin: "btn-fill-admin",
  btnFillBuyer: "btn-fill-buyer",

  // View 2: Workspace Admin Pabrik & Tabs
  viewAdmin: "view-admin",
  tabBtnGenerator: "tab-btn-generator",
  tabBtnCatalog: "tab-btn-catalog",
  tabBtnLab: "tab-btn-lab",
  tabPanelGenerator: "tab-panel-generator",
  tabPanelCatalog: "tab-panel-catalog",
  tabPanelLab: "tab-panel-lab",

  // Admin Tab 1: Form Produk & Generator Kode
  presetContainer: "preset-container",
  productNameInput: "product-name-input",
  productCategorySelect: "product-category-select",
  productSerialInput: "product-serial-input",
  productBatchInput: "product-batch-input",
  productPriceInput: "product-price-input",
  productFormValidation: "product-form-validation",
  cipherSelect: "cipher-select",
  adminKeyInput: "admin-key-input",
  btnSaveKey: "btn-save-key",
  adminKeyValidation: "admin-key-validation",
  btnGenerateCode: "btn-generate-code",
  btnGenerateBatch: "btn-generate-batch",
  tagCardSummary: "tag-card-summary",
  tagCardCodeOutput: "tag-card-code-output",
  btnCopyTagCode: "btn-copy-tag-code",
  copyFeedback: "copy-feedback",
  tagCardAvalanche: "tag-card-avalanche",

  // Admin Tab 2: Katalog & Encrypted Storage Inspector
  catalogCountBadge: "catalog-count-badge",
  catalogTableBody: "catalog-table-body",
  btnInspectStorage: "btn-inspect-storage",
  btnExportJson: "btn-export-json",
  btnImportJson: "btn-import-json",
  importFileInput: "import-file-input",
  btnResetData: "btn-reset-data",
  storagePreview: "storage-preview",

  // Admin Tab 3: Lab Uji Serangan (Cryptanalysis Lab)
  labLeakAlert: "lab-leak-alert",
  btnLabFreq: "btn-lab-freq",
  labEntropyValue: "lab-entropy-value",
  labAvalancheValue: "lab-avalanche-value",
  labFreqChart: "lab-freq-chart",
  btnLabBruteforce: "btn-lab-bruteforce",
  labBruteforceOutput: "lab-bruteforce-output",
  labTamperInput: "lab-tamper-input",
  btnLabLoadLatest: "btn-lab-load-latest",
  btnLabTamper: "btn-lab-tamper",
  btnLabTamper47: "btn-lab-tamper-47",
  labTestKeyInput: "lab-test-key-input",
  btnLabVerify: "btn-lab-verify",
  labVerifyResult: "lab-verify-result",

  // View 3: Portal Pembeli / Verifier
  viewBuyer: "view-buyer",
  buyerCodeInput: "buyer-code-input",
  btnVerifyCode: "btn-verify-code",
  btnClearBuyer: "btn-clear-buyer",
  buyerKeyInput: "buyer-key-input",
  btnBuyerResetKey: "btn-buyer-reset-key",
  buyerCertCard: "buyer-cert-card",
  buyerCertBadge: "buyer-cert-badge",
  buyerCertTitle: "buyer-cert-title",
  buyerCertReason: "buyer-cert-reason",
  buyerCertFields: "buyer-cert-fields",
  buyerCertNote: "buyer-cert-note",
  buyerHistoryList: "buyer-history-list"
});

/**
 * Mengambil seluruh elemen DOM yang tercantum pada kontrak `DOM_SELECTORS`.
 *
 * @param {ParentNode} [root=document] Node akar tempat pencarian elemen.
 * @returns {Record<keyof typeof DOM_SELECTORS, HTMLElement>} Peta referensi elemen DOM.
 */
export function resolveDomElements(root = document) {
  const elements = {};
  const missing = [];

  for (const [propName, dataJsValue] of Object.entries(DOM_SELECTORS)) {
    const found = root.querySelector(`[data-js="${dataJsValue}"]`);
    if (!found) {
      missing.push(dataJsValue);
    } else {
      elements[propName] = found;
    }
  }

  if (missing.length > 0) {
    throw new Error(`Kontrak DOM tidak lengkap. Atribut data-js hilang: ${missing.join(", ")}`);
  }

  return elements;
}
