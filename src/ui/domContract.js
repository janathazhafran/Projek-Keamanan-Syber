/**
 * @fileoverview Kontrak terpusat seluruh atribut `data-js="..."` untuk VeriSeal.
 * Memisahkan selektor inti (`CORE_DOM_SELECTORS`) dari selektor addendum (`ADDENDUM_DOM_SELECTORS`)
 * agar penggabungan desain UI eksternal bersifat null-safe tanpa memicu crash.
 */

export const CORE_DOM_SELECTORS = Object.freeze({
  // Header Global
  globalHeader: "global-header",
  headerRoleBadge: "header-role-badge",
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

  // Admin Tab 3: Audit Keamanan Cipher (Internal QA)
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

export const ADDENDUM_DOM_SELECTORS = Object.freeze({
  // Admin Tab 2: 4 Counter Operasional, Filter Katalog & Log Insiden
  statTotalProducts: "stat-total-products",
  statClaimedProducts: "stat-claimed-products",
  statRevokedProducts: "stat-revoked-products",
  statTotalIncidents: "stat-total-incidents",
  catalogSearchInput: "catalog-search-input",
  catalogCategoryFilter: "catalog-category-filter",
  incidentLogList: "incident-log-list",

  // Portal Pembeli: Laporan Penjual, Cetak Sertifikat, Koleksi & Etalase E-Commerce
  sellerReportBox: "seller-report-box",
  sellerStoreInput: "seller-store-input",
  sellerNoteInput: "seller-note-input",
  btnSubmitSellerReport: "btn-submit-seller-report",
  sellerReportFeedback: "seller-report-feedback",
  btnPrintCertificate: "btn-print-certificate",
  buyerCollectionList: "buyer-collection-list",
  buyerShopGrid: "buyer-shop-grid",
  buyerShopCategoryFilter: "buyer-shop-category-filter",
  buyerShopStatusNote: "buyer-shop-status-note",
  buyerDetailModal: "buyer-detail-modal",
  buyerDetailClose: "buyer-detail-close",
  buyerDetailImg: "buyer-detail-img",
  buyerDetailCategory: "buyer-detail-category",
  buyerDetailStoreBadge: "buyer-detail-store-badge",
  buyerDetailTitle: "buyer-detail-title",
  buyerDetailStoreMeta: "buyer-detail-store-meta",
  buyerDetailPrice: "buyer-detail-price",
  buyerDetailPriceStrike: "buyer-detail-price-strike",
  buyerDetailDesc: "buyer-detail-desc",
  buyerDetailTagCode: "buyer-detail-tag-code",
  btnCopyDetailTag: "btn-copy-detail-tag",
  detailCopyFeedback: "detail-copy-feedback"
});

export const DOM_SELECTORS = Object.freeze({
  ...CORE_DOM_SELECTORS,
  ...ADDENDUM_DOM_SELECTORS
});

/**
 * Mengambil elemen DOM terpusat secara null-safe untuk seluruh selektor addendum.
 * Hanya melempar Error apabila selektor inti (`CORE_DOM_SELECTORS`) hilang;
 * selektor tambahan yang belum ada di HTML dikembalikan sebagai `null`.
 *
 * @param {ParentNode} [root=document] Node akar tempat pencarian elemen.
 * @returns {Record<keyof typeof DOM_SELECTORS, HTMLElement|null>} Peta referensi elemen DOM.
 */
export function resolveDomElements(root = document) {
  const elements = {};
  const missingCore = [];

  for (const [propName, dataJsValue] of Object.entries(CORE_DOM_SELECTORS)) {
    const found = root.querySelector(`[data-js="${dataJsValue}"]`);
    if (!found) {
      missingCore.push(dataJsValue);
    } else {
      elements[propName] = found;
    }
  }

  if (missingCore.length > 0) {
    throw new Error(`Kontrak DOM inti tidak lengkap. Atribut hilang: ${missingCore.join(", ")}`);
  }

  for (const [propName, dataJsValue] of Object.entries(ADDENDUM_DOM_SELECTORS)) {
    elements[propName] = root.querySelector(`[data-js="${dataJsValue}"]`);
  }

  return elements;
}
