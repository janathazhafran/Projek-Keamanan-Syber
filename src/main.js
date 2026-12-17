/**
 * @fileoverview Entry point aplikasi VeriSeal. Mengatur login berbasis peran,
 * perpindahan view Admin Pabrik (3 tab) vs Portal Pembeli, generator kode tag produk,
 * lab kriptanalisis, serta persistensi katalog dan token klaim anti-kloning.
 */

import {
  assertAdminRole,
  DEMO_ACCOUNTS,
  loadActiveSession,
  loginWithCredentials,
  logoutSession,
  ROLES
} from "./core/authService.js";
import {
  createBatchProductRecords,
  createProductTagRecord,
  markCatalogProductClaimed,
  PRODUCT_PRESETS
} from "./core/productService.js";
import {
  clearRegistryState,
  createDefaultRegistryState,
  exportRegistryAsJson,
  inspectRegistryRaw,
  loadRegistryState,
  parseImportedRegistryJson,
  saveRegistryState
} from "./core/storageAdapter.js";
import {
  CHARSET_SIZE,
  charToIndex,
  indexToChar,
  isPrintableAsciiChar,
  safeMod
} from "./crypto/charset.js";
import {
  CIPHER_MODES,
  DEFAULT_KEYS,
  parseTagCode,
  stripProtocolPrefix,
  validateKeyForMode
} from "./crypto/cipherFactory.js";
import { runCaesarBruteForce } from "./security/bruteForceSim.js";
import {
  analyzeCiphertextTraffic,
  calculateAvalancheRate,
  detectFormatLeakage
} from "./security/frequencyAnalyzer.js";
import { createIntegrityGuard } from "./security/integrityGuard.js";
import { resolveDomElements } from "./ui/domContract.js";
import {
  renderBruteForceOutput,
  renderBuyerCertificate,
  renderBuyerHistory,
  renderCatalogTable,
  renderFrequencyChart,
  renderGeneratedTagCard,
  renderLabVerifyResult,
  renderLeakAlert,
  renderValidationMessage
} from "./ui/renderer.js";

function initializeVeriSealApp() {
  const elements = resolveDomElements(document);
  const integrityGuard = createIntegrityGuard();

  const loaded = loadRegistryState();
  const registry = loaded.state;
  integrityGuard.hydrateClaimedTokens(registry.claimedTokens);

  const uiState = {
    session: loadActiveSession(),
    activeAdminTab: "generator",
    lastGeneratedRecord: registry.products[registry.products.length - 1] ?? null,
    lastAvalancheSummary: computeLatestAvalancheText(registry.products, registry.activeAlgorithm),
    lastBruteForceResult: null,
    lastBruteForceAlgorithm: CIPHER_MODES.CAESAR,
    lastBuyerVerifyResult: null,
    lastLabVerifyResult: null,
    buyerOverrideKey: null
  };

  function persistAllState() {
    registry.claimedTokens = integrityGuard.exportClaimedTokens();
    saveRegistryState(registry);
  }

  function updateHeaderStatus() {
    if (!uiState.session) {
      elements.globalHeader.classList.add("is-hidden");
      return;
    }

    elements.globalHeader.classList.remove("is-hidden");
    elements.headerRoleBadge.textContent = uiState.session.displayName;
    elements.headerRoleBadge.className =
      uiState.session.role === ROLES.ADMIN
        ? "status-badge status-badge--info"
        : "status-badge status-badge--ok";
    elements.headerCipherStatus.textContent = `${registry.activeAlgorithm} · Kunci: ${registry.activeBrandKey}`;
  }

  function switchActiveRoleView() {
    updateHeaderStatus();

    if (!uiState.session) {
      elements.viewLogin.classList.remove("is-hidden");
      elements.viewAdmin.classList.add("is-hidden");
      elements.viewBuyer.classList.add("is-hidden");
      return;
    }

    elements.viewLogin.classList.add("is-hidden");

    if (uiState.session.role === ROLES.ADMIN) {
      elements.viewAdmin.classList.remove("is-hidden");
      elements.viewBuyer.classList.add("is-hidden");
      syncAdminControlsFromRegistry();
      renderAdminViews();
      return;
    }

    elements.viewAdmin.classList.add("is-hidden");
    elements.viewBuyer.classList.remove("is-hidden");
    syncBuyerKeyToBrand();
    renderBuyerViews();
  }

  function switchAdminTab(tabKey) {
    uiState.activeAdminTab = tabKey;

    const tabs = [
      { key: "generator", btn: elements.tabBtnGenerator, panel: elements.tabPanelGenerator },
      { key: "catalog", btn: elements.tabBtnCatalog, panel: elements.tabPanelCatalog },
      { key: "lab", btn: elements.tabBtnLab, panel: elements.tabPanelLab }
    ];

    for (const item of tabs) {
      const active = item.key === tabKey;
      item.btn.classList.toggle("is-active", active);
      item.panel.classList.toggle("is-hidden", !active);
    }

    if (tabKey === "lab") {
      refreshLabAnalytics();
      if (!elements.labTamperInput.value.trim() && uiState.lastGeneratedRecord) {
        elements.labTamperInput.value = uiState.lastGeneratedRecord.code;
      }
    } else if (tabKey === "catalog") {
      renderCatalogTable(elements.catalogTableBody, elements.catalogCountBadge, registry.products);
    }
  }

  function syncAdminControlsFromRegistry() {
    elements.cipherSelect.value = registry.activeAlgorithm;
    elements.adminKeyInput.value = registry.activeBrandKey;
    elements.labTestKeyInput.value = registry.activeBrandKey;
    validateAdminKeyInput();
  }

  function syncBuyerKeyToBrand() {
    uiState.buyerOverrideKey = null;
    elements.buyerKeyInput.value = registry.activeBrandKey;
  }

  function validateAdminKeyInput() {
    const validation = validateKeyForMode(elements.cipherSelect.value, elements.adminKeyInput.value);
    renderValidationMessage(elements.adminKeyValidation, validation.valid, validation.message);
    return validation;
  }

  function renderAdminViews() {
    renderGeneratedTagCard(
      {
        summaryEl: elements.tagCardSummary,
        codeEl: elements.tagCardCodeOutput,
        avalancheEl: elements.tagCardAvalanche,
        copyBtn: elements.btnCopyTagCode
      },
      uiState.lastGeneratedRecord,
      uiState.lastAvalancheSummary
    );
    renderCatalogTable(elements.catalogTableBody, elements.catalogCountBadge, registry.products);
    refreshLabAnalytics();
    renderLabVerifyResult(elements.labVerifyResult, uiState.lastLabVerifyResult);
    renderBruteForceOutput(
      elements.labBruteforceOutput,
      uiState.lastBruteForceResult,
      uiState.lastBruteForceAlgorithm
    );
  }

  function renderBuyerViews() {
    renderBuyerCertificate(
      {
        card: elements.buyerCertCard,
        badge: elements.buyerCertBadge,
        title: elements.buyerCertTitle,
        reason: elements.buyerCertReason,
        fields: elements.buyerCertFields,
        note: elements.buyerCertNote
      },
      uiState.lastBuyerVerifyResult
    );
    renderBuyerHistory(elements.buyerHistoryList, registry.verificationHistory);
  }

  function refreshLabAnalytics() {
    const activeAlgo = elements.cipherSelect.value;
    const modeProducts = registry.products.filter((item) => item.algorithm === activeAlgo);
    const modeCodes = modeProducts.map((item) => item.code);

    const analysis = analyzeCiphertextTraffic(modeCodes);
    renderFrequencyChart(elements.labFreqChart, analysis, activeAlgo);

    elements.labEntropyValue.textContent =
      analysis.totalChars > 0
        ? `${analysis.entropyBits.toFixed(3)} bit/karakter`
        : "0.000 bit/karakter";

    if (modeProducts.length >= 2) {
      const prev = modeProducts[modeProducts.length - 2].code;
      const curr = modeProducts[modeProducts.length - 1].code;
      const avalanche = calculateAvalancheRate(prev, curr);
      elements.labAvalancheValue.textContent = avalanche.comparable
        ? `${avalanche.percentage.toFixed(1)}% (${avalanche.changedChars}/${avalanche.maxLength} kar)`
        : "--";
    } else {
      elements.labAvalancheValue.textContent = "-- (min. 2 kode)";
    }

    const latestForLeak = modeProducts[modeProducts.length - 1] ?? uiState.lastGeneratedRecord;
    if (latestForLeak) {
      const leakReport = detectFormatLeakage(latestForLeak.code, latestForLeak.algorithm);
      renderLeakAlert(elements.labLeakAlert, leakReport);
    } else {
      renderLeakAlert(elements.labLeakAlert, {
        hasLeak: false,
        summary: "Belum ada kode produk untuk diinspeksi."
      });
    }
  }

  function computeLatestAvalancheText(products, algorithm) {
    const sameMode = products.filter((item) => item.algorithm === algorithm);
    if (sameMode.length < 2) {
      return "Avalanche: -- (buat minimal 2 kode pada mode ini untuk membandingkan)";
    }
    const prev = sameMode[sameMode.length - 2].code;
    const curr = sameMode[sameMode.length - 1].code;
    const result = calculateAvalancheRate(prev, curr);
    return result.comparable
      ? `Avalanche dibanding kode sebelumnya: ${result.percentage.toFixed(1)}% (${result.changedChars}/${result.maxLength} karakter berubah)`
      : "Avalanche: --";
  }

  function readProductFormInput() {
    return {
      name: elements.productNameInput.value,
      category: elements.productCategorySelect.value,
      serial: elements.productSerialInput.value,
      batch: elements.productBatchInput.value,
      price: elements.productPriceInput.value
    };
  }

  function showProductFormError(message) {
    elements.productFormValidation.classList.remove("is-hidden");
    renderValidationMessage(elements.productFormValidation, false, message);
  }

  function hideProductFormError() {
    elements.productFormValidation.classList.add("is-hidden");
    elements.productFormValidation.textContent = "";
  }

  function handleSaveBrandKey() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      showProductFormError(guard.reason);
      return false;
    }

    const validation = validateAdminKeyInput();
    if (!validation.valid) {
      return false;
    }

    registry.activeAlgorithm = elements.cipherSelect.value;
    registry.activeBrandKey = elements.adminKeyInput.value;
    elements.labTestKeyInput.value = registry.activeBrandKey;
    persistAllState();
    updateHeaderStatus();
    renderValidationMessage(
      elements.adminKeyValidation,
      true,
      `Kunci brand aktif disimpan (${registry.activeAlgorithm}).`
    );
    return true;
  }

  function handleGenerateSingleProduct() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      showProductFormError(guard.reason);
      return;
    }

    const keyValidation = validateAdminKeyInput();
    if (!keyValidation.valid) {
      return;
    }

    const created = createProductTagRecord({
      product: readProductFormInput(),
      algorithm: elements.cipherSelect.value,
      masterKey: elements.adminKeyInput.value
    });

    if (!created.ok) {
      showProductFormError(created.reason);
      return;
    }

    hideProductFormError();
    registry.activeAlgorithm = elements.cipherSelect.value;
    registry.activeBrandKey = elements.adminKeyInput.value;
    registry.products.push(created.record);
    uiState.lastGeneratedRecord = created.record;
    uiState.lastAvalancheSummary = computeLatestAvalancheText(
      registry.products,
      registry.activeAlgorithm
    );
    elements.labTamperInput.value = created.record.code;
    elements.labTestKeyInput.value = registry.activeBrandKey;
    elements.copyFeedback.textContent = "";

    persistAllState();
    updateHeaderStatus();
    renderAdminViews();
  }

  function handleGenerateFiveBatch() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      showProductFormError(guard.reason);
      return;
    }

    const keyValidation = validateAdminKeyInput();
    if (!keyValidation.valid) {
      return;
    }

    const batchResult = createBatchProductRecords({
      baseProduct: readProductFormInput(),
      algorithm: elements.cipherSelect.value,
      masterKey: elements.adminKeyInput.value,
      count: 5
    });

    if (!batchResult.ok) {
      showProductFormError(batchResult.reason);
      return;
    }

    hideProductFormError();
    registry.activeAlgorithm = elements.cipherSelect.value;
    registry.activeBrandKey = elements.adminKeyInput.value;
    registry.products.push(...batchResult.records);
    const newest = batchResult.records[batchResult.records.length - 1];
    uiState.lastGeneratedRecord = newest;
    uiState.lastAvalancheSummary = computeLatestAvalancheText(
      registry.products,
      registry.activeAlgorithm
    );
    elements.labTamperInput.value = newest.code;
    elements.labTestKeyInput.value = registry.activeBrandKey;
    elements.copyFeedback.textContent = "";

    persistAllState();
    updateHeaderStatus();
    renderAdminViews();
  }

  function handleCipherModeChange() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      return;
    }

    const nextAlgorithm = elements.cipherSelect.value;
    const defaultSet = new Set(Object.values(DEFAULT_KEYS));
    if (defaultSet.has(elements.adminKeyInput.value)) {
      elements.adminKeyInput.value = DEFAULT_KEYS[nextAlgorithm];
    }

    registry.activeAlgorithm = nextAlgorithm;
    const validation = validateAdminKeyInput();
    if (validation.valid) {
      registry.activeBrandKey = elements.adminKeyInput.value;
      elements.labTestKeyInput.value = registry.activeBrandKey;
      persistAllState();
      updateHeaderStatus();
    }

    uiState.lastAvalancheSummary = computeLatestAvalancheText(registry.products, nextAlgorithm);
    refreshLabAnalytics();
  }

  function handleLabTamper(deltaStep) {
    const raw = elements.labTamperInput.value.trim();
    if (!raw) {
      return;
    }

    const parsed = parseTagCode(raw);
    if (!parsed.ok) {
      return;
    }

    const { prefix, payload, algorithm } = parsed;
    let targetIndex = Math.floor(payload.length / 2);

    if (algorithm === CIPHER_MODES.DYNAMIC_SUB && payload.length >= 9) {
      // Pastikan mutasi selalu berada pada bagian encBody (indeks >= 8)
      targetIndex = Math.min(payload.length - 1, 8 + Math.floor((payload.length - 8) / 2));
    }

    const originalChar = payload[targetIndex];
    const mutatedChar = mutateCharacterByDelta(originalChar, deltaStep);
    const nextPayload =
      payload.slice(0, targetIndex) + mutatedChar + payload.slice(targetIndex + 1);

    elements.labTamperInput.value = prefix + nextPayload;
  }

  function handleLabRunVerify() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      return;
    }

    const result = integrityGuard.verifyProductCode({
      code: elements.labTamperInput.value,
      key: elements.labTestKeyInput.value,
      recordClaim: true
    });

    if (result.ok && result.status === "AUTHENTIC") {
      markCatalogProductClaimed(registry.products, elements.labTamperInput.value, result.claimedAt);
    }

    uiState.lastLabVerifyResult = result;
    persistAllState();
    renderAdminViews();
  }

  function handleLabBruteForce() {
    const targetCode =
      elements.labTamperInput.value.trim() ||
      findLatestCodeByAlgorithm(registry.products, CIPHER_MODES.CAESAR) ||
      uiState.lastGeneratedRecord?.code ||
      "";

    if (!targetCode) {
      uiState.lastBruteForceResult = null;
      renderBruteForceOutput(elements.labBruteforceOutput, null, CIPHER_MODES.CAESAR);
      return;
    }

    const parsed = parseTagCode(targetCode);
    uiState.lastBruteForceAlgorithm = parsed.ok ? parsed.algorithm : CIPHER_MODES.CAESAR;
    uiState.lastBruteForceResult = runCaesarBruteForce(targetCode);
    renderBruteForceOutput(
      elements.labBruteforceOutput,
      uiState.lastBruteForceResult,
      uiState.lastBruteForceAlgorithm
    );
  }

  function handleBuyerVerify() {
    const rawCode = elements.buyerCodeInput.value;
    const keyToUse = elements.buyerKeyInput.value;

    const result = integrityGuard.verifyProductCode({
      code: rawCode,
      key: keyToUse,
      recordClaim: true
    });

    if (result.ok && result.status === "AUTHENTIC") {
      markCatalogProductClaimed(registry.products, rawCode, result.claimedAt);
    }

    uiState.lastBuyerVerifyResult = result;
    registry.verificationHistory.push({
      status: result.status,
      summary: result.product
        ? `${result.product.name} (${result.product.serial})`
        : result.reason,
      checkedAt: Date.now()
    });

    persistAllState();
    renderBuyerViews();
  }

  async function copyTextWithFeedback(textToCopy, feedbackEl) {
    if (!textToCopy) {
      return;
    }

    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(textToCopy);
      } else {
        fallbackCopyText(textToCopy);
      }
      if (feedbackEl) {
        feedbackEl.textContent = "Tersalin";
        setTimeout(() => {
          feedbackEl.textContent = "";
        }, 1800);
      }
    } catch {
      fallbackCopyText(textToCopy);
      if (feedbackEl) {
        feedbackEl.textContent = "Tersalin";
      }
    }
  }

  function handleExportJson() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      return;
    }

    const content = exportRegistryAsJson(registry);
    elements.storagePreview.textContent = content;

    const blob = new Blob([content], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `veriseal-registry-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function handleImportJsonFile(event) {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      return;
    }

    const file = event.target.files?.[0];
    if (!file) {
      return;
    }

    try {
      const text = await file.text();
      const parsed = parseImportedRegistryJson(text);
      if (!parsed.ok) {
        elements.storagePreview.textContent = `ERROR IMPORT: ${parsed.reason}`;
        return;
      }

      Object.assign(registry, parsed.state);
      integrityGuard.hydrateClaimedTokens(registry.claimedTokens);
      uiState.lastGeneratedRecord = registry.products[registry.products.length - 1] ?? null;
      uiState.lastAvalancheSummary = computeLatestAvalancheText(
        registry.products,
        registry.activeAlgorithm
      );
      persistAllState();
      syncAdminControlsFromRegistry();
      updateHeaderStatus();
      renderAdminViews();
      elements.storagePreview.textContent = inspectRegistryRaw();
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      elements.storagePreview.textContent = `ERROR IMPORT: ${msg}`;
    }
  }

  function handleResetAllData() {
    const guard = assertAdminRole(uiState.session);
    if (!guard.authorized) {
      return;
    }

    clearRegistryState();
    const fresh = createDefaultRegistryState();
    Object.assign(registry, fresh);
    integrityGuard.resetClaimedTokens();

    uiState.lastGeneratedRecord = null;
    uiState.lastAvalancheSummary = "Avalanche: -- (buat minimal 2 kode untuk membandingkan)";
    uiState.lastBruteForceResult = null;
    uiState.lastLabVerifyResult = null;
    uiState.lastBuyerVerifyResult = null;
    elements.labTamperInput.value = "";
    elements.buyerCodeInput.value = "";

    syncAdminControlsFromRegistry();
    updateHeaderStatus();
    renderAdminViews();
    elements.storagePreview.textContent = inspectRegistryRaw();
  }

  // Event Binding: Login & Logout
  elements.btnFillAdmin.addEventListener("click", () => {
    const adminAcc = DEMO_ACCOUNTS.find((acc) => acc.role === ROLES.ADMIN);
    if (adminAcc) {
      elements.loginUsername.value = adminAcc.username;
      elements.loginPassword.value = adminAcc.password;
      elements.loginError.classList.add("is-hidden");
    }
  });

  elements.btnFillBuyer.addEventListener("click", () => {
    const buyerAcc = DEMO_ACCOUNTS.find((acc) => acc.role === ROLES.BUYER);
    if (buyerAcc) {
      elements.loginUsername.value = buyerAcc.username;
      elements.loginPassword.value = buyerAcc.password;
      elements.loginError.classList.add("is-hidden");
    }
  });

  elements.loginForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const auth = loginWithCredentials(elements.loginUsername.value, elements.loginPassword.value);
    if (!auth.ok) {
      elements.loginError.classList.remove("is-hidden");
      elements.loginError.textContent = auth.reason;
      return;
    }

    elements.loginError.classList.add("is-hidden");
    elements.loginPassword.value = "";
    uiState.session = auth.session;
    switchActiveRoleView();
  });

  elements.btnLogout.addEventListener("click", () => {
    logoutSession();
    uiState.session = null;
    uiState.lastBuyerVerifyResult = null;
    switchActiveRoleView();
  });

  // Event Binding: Admin Tabs
  elements.tabBtnGenerator.addEventListener("click", () => switchAdminTab("generator"));
  elements.tabBtnCatalog.addEventListener("click", () => switchAdminTab("catalog"));
  elements.tabBtnLab.addEventListener("click", () => switchAdminTab("lab"));

  // Event Binding: Admin Tab 1 (Generator)
  elements.presetContainer.addEventListener("click", (event) => {
    const btn = event.target.closest("button[data-preset]");
    if (!btn) {
      return;
    }
    const preset = PRODUCT_PRESETS[btn.getAttribute("data-preset")];
    if (!preset) {
      return;
    }
    elements.productNameInput.value = preset.name;
    elements.productCategorySelect.value = preset.category;
    elements.productSerialInput.value = preset.serial;
    elements.productBatchInput.value = preset.batch;
    elements.productPriceInput.value = preset.price;
    hideProductFormError();
  });

  elements.cipherSelect.addEventListener("change", handleCipherModeChange);
  elements.adminKeyInput.addEventListener("input", validateAdminKeyInput);
  elements.btnSaveKey.addEventListener("click", handleSaveBrandKey);
  elements.btnGenerateCode.addEventListener("click", handleGenerateSingleProduct);
  elements.btnGenerateBatch.addEventListener("click", handleGenerateFiveBatch);
  elements.btnCopyTagCode.addEventListener("click", () => {
    copyTextWithFeedback(uiState.lastGeneratedRecord?.code || "", elements.copyFeedback);
  });

  // Event Binding: Admin Tab 2 (Catalog & Storage)
  elements.catalogTableBody.addEventListener("click", (event) => {
    const copyBtn = event.target.closest("button[data-copy-code]");
    if (!copyBtn) {
      return;
    }
    const code = copyBtn.getAttribute("data-copy-code") || "";
    copyTextWithFeedback(code, null);
    const prevText = copyBtn.textContent;
    copyBtn.textContent = "Tersalin";
    setTimeout(() => {
      copyBtn.textContent = prevText;
    }, 1500);
  });

  elements.btnInspectStorage.addEventListener("click", () => {
    elements.storagePreview.textContent = inspectRegistryRaw();
  });
  elements.btnExportJson.addEventListener("click", handleExportJson);
  elements.btnImportJson.addEventListener("click", () => {
    elements.importFileInput.value = "";
    elements.importFileInput.click();
  });
  elements.importFileInput.addEventListener("change", handleImportJsonFile);
  elements.btnResetData.addEventListener("click", handleResetAllData);

  // Event Binding: Admin Tab 3 (Attack Lab)
  elements.btnLabFreq.addEventListener("click", refreshLabAnalytics);
  elements.btnLabBruteforce.addEventListener("click", handleLabBruteForce);
  elements.btnLabLoadLatest.addEventListener("click", () => {
    const latest = registry.products[registry.products.length - 1];
    if (latest) {
      elements.labTamperInput.value = latest.code;
    }
  });
  elements.btnLabTamper.addEventListener("click", () => handleLabTamper(1));
  elements.btnLabTamper47.addEventListener("click", () => handleLabTamper(47));
  elements.btnLabVerify.addEventListener("click", handleLabRunVerify);

  // Event Binding: Buyer Portal
  elements.btnVerifyCode.addEventListener("click", handleBuyerVerify);
  elements.btnClearBuyer.addEventListener("click", () => {
    elements.buyerCodeInput.value = "";
    uiState.lastBuyerVerifyResult = null;
    renderBuyerViews();
  });
  elements.btnBuyerResetKey.addEventListener("click", syncBuyerKeyToBrand);

  // Inisialisasi awal
  if (loaded.recoveredFromCorruption) {
    elements.storagePreview.textContent = `PEMULIHAN AMAN: ${loaded.reason}`;
  }
  switchAdminTab("generator");
  switchActiveRoleView();
}

function mutateCharacterByDelta(char, deltaStep) {
  if (isPrintableAsciiChar(char)) {
    return indexToChar(safeMod(charToIndex(char) + deltaStep, CHARSET_SIZE));
  }
  return char === "X" ? "Y" : "X";
}

function findLatestCodeByAlgorithm(products, algorithm) {
  for (let index = products.length - 1; index >= 0; index -= 1) {
    if (products[index].algorithm === algorithm) {
      return products[index].code;
    }
  }
  return null;
}

function fallbackCopyText(text) {
  const temp = document.createElement("textarea");
  temp.value = text;
  temp.setAttribute("readonly", "");
  temp.style.position = "fixed";
  temp.style.left = "-9999px";
  document.body.appendChild(temp);
  temp.select();
  try {
    document.execCommand("copy");
  } finally {
    temp.remove();
  }
}

document.addEventListener("DOMContentLoaded", initializeVeriSealApp);
