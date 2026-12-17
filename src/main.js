/**
 * @fileoverview Entry point aplikasi VeriSeal. Mengatur autentikasi role-based,
 * generator produk, pre-seeding, status REVOKED_CODE, log insiden, laporan penjual,
 * koleksi pembeli, serta integrasi null-safe terhadap elemen kontrak DOM.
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
  addProductToBuyerCollection,
  appendCatalogLifecycleEvent,
  buildBuyerMarketplaceListings,
  computeAdminStats,
  createBatchProductRecords,
  createMarketplaceSimulationExtras,
  createProductTagRecord,
  createSecurityIncident,
  filterCatalogProducts,
  findCatalogProduct,
  markCatalogProductClaimed,
  PRODUCT_PRESETS,
  submitSellerReport,
  toggleRevokeProduct
} from "./core/productService.js";
import {
  exportRegistryAsJson,
  inspectRegistryRaw,
  loadRegistryState,
  parseImportedRegistryJson,
  resetRegistryToSeed,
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
  renderAdminStats,
  renderBruteForceOutput,
  renderBuyerCertificate,
  renderBuyerCollections,
  renderBuyerHistory,
  renderBuyerMarketplace,
  renderBuyerProductDetail,
  renderCatalogTable,
  renderFrequencyChart,
  renderGeneratedTagCard,
  renderIncidentLog,
  renderLabVerifyResult,
  renderLeakAlert,
  renderValidationMessage
} from "./ui/renderer.js";

const INCIDENT_THREAT_TYPES = new Set([
  "CLONED_CODE",
  "TAMPERED_CODE",
  "INVALID_KEY",
  "REVOKED_CODE"
]);

function bindEvent(element, eventName, handler) {
  if (!element) {
    return;
  }
  element.addEventListener(eventName, handler);
}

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
    lastIncidentId: null,
    lastLabVerifyResult: null,
    marketplaceExtrasKey: registry.activeBrandKey,
    marketplaceExtras: createMarketplaceSimulationExtras(registry.activeBrandKey),
    selectedShopListingId: "",
    activeDetailListing: null,
    lastCopiedListing: null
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
      renderCatalogAndIncidents();
    }
  }

  function syncAdminControlsFromRegistry() {
    elements.cipherSelect.value = registry.activeAlgorithm;
    elements.adminKeyInput.value = registry.activeBrandKey;
    elements.labTestKeyInput.value = registry.activeBrandKey;
    validateAdminKeyInput();
  }

  function syncBuyerKeyToBrand() {
    elements.buyerKeyInput.value = registry.activeBrandKey;
  }

  function validateAdminKeyInput() {
    const validation = validateKeyForMode(elements.cipherSelect.value, elements.adminKeyInput.value);
    renderValidationMessage(elements.adminKeyValidation, validation.valid, validation.message);
    return validation;
  }

  function renderCatalogAndIncidents() {
    const stats = computeAdminStats(registry.products, registry.securityIncidents);
    renderAdminStats(
      {
        totalEl: elements.statTotalProducts,
        claimedEl: elements.statClaimedProducts,
        revokedEl: elements.statRevokedProducts,
        incidentsEl: elements.statTotalIncidents
      },
      stats
    );

    const searchQuery = elements.catalogSearchInput ? elements.catalogSearchInput.value : "";
    const category = elements.catalogCategoryFilter ? elements.catalogCategoryFilter.value : "ALL";
    const filtered = filterCatalogProducts(registry.products, { searchQuery, category });

    renderCatalogTable(
      elements.catalogTableBody,
      elements.catalogCountBadge,
      filtered,
      registry.products.length
    );
    renderIncidentLog(elements.incidentLogList, registry.securityIncidents);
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
    renderCatalogAndIncidents();
    refreshLabAnalytics();
    renderLabVerifyResult(elements.labVerifyResult, uiState.lastLabVerifyResult);
    renderBruteForceOutput(
      elements.labBruteforceOutput,
      uiState.lastBruteForceResult,
      uiState.lastBruteForceAlgorithm
    );
  }

  function getActiveMarketplaceListings(applyFilter = true) {
    if (uiState.marketplaceExtrasKey !== registry.activeBrandKey) {
      uiState.marketplaceExtrasKey = registry.activeBrandKey;
      uiState.marketplaceExtras = createMarketplaceSimulationExtras(registry.activeBrandKey);
    }
    const category =
      applyFilter && elements.buyerShopCategoryFilter
        ? elements.buyerShopCategoryFilter.value
        : "ALL";
    return buildBuyerMarketplaceListings(registry.products, uiState.marketplaceExtras, category);
  }

  function getDetailModalTargets() {
    return {
      modal: elements.buyerDetailModal,
      img: elements.buyerDetailImg,
      category: elements.buyerDetailCategory,
      storeBadge: elements.buyerDetailStoreBadge,
      title: elements.buyerDetailTitle,
      storeMeta: elements.buyerDetailStoreMeta,
      price: elements.buyerDetailPrice,
      priceStrike: elements.buyerDetailPriceStrike,
      desc: elements.buyerDetailDesc,
      tagCode: elements.buyerDetailTagCode,
      copyFeedback: elements.detailCopyFeedback
    };
  }

  function closeBuyerDetailModal() {
    uiState.activeDetailListing = null;
    renderBuyerProductDetail(getDetailModalTargets(), null);
  }

  function renderBuyerViews() {
    renderBuyerMarketplace(
      elements.buyerShopGrid,
      getActiveMarketplaceListings(true),
      uiState.selectedShopListingId
    );
    renderBuyerProductDetail(getDetailModalTargets(), uiState.activeDetailListing);
    renderBuyerCertificate(
      {
        card: elements.buyerCertCard,
        badge: elements.buyerCertBadge,
        title: elements.buyerCertTitle,
        reason: elements.buyerCertReason,
        fields: elements.buyerCertFields,
        note: elements.buyerCertNote,
        printBtn: elements.btnPrintCertificate,
        sellerReportBox: elements.sellerReportBox
      },
      uiState.lastBuyerVerifyResult
    );
    renderBuyerHistory(elements.buyerHistoryList, registry.verificationHistory);

    const buyerAccount = uiState.session?.username || "pembeli";
    const items = registry.buyerCollections[buyerAccount] || [];
    renderBuyerCollections(elements.buyerCollectionList, items);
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

  /**
   * Alur terpusat verifikasi kode termasuk deteksi REVOKED_CODE, pencatatan lifecycle,
   * log insiden pemalsuan otomatis, dan penambahan koleksi barang asli pembeli.
   */
  function executeVerificationFlow({ rawCode, key, actor, recordClaim, recordIncident }) {
    const preCheck = integrityGuard.verifyProductCode({
      code: rawCode,
      key,
      recordClaim: false
    });

    const matchedCatalog = findCatalogProduct(
      registry.products,
      rawCode,
      preCheck.product,
      preCheck.algorithm
    );

    let finalResult = preCheck;

    if (
      (preCheck.ok || preCheck.status === "CLONED_CODE") &&
      matchedCatalog &&
      matchedCatalog.revoked === true
    ) {
      finalResult = {
        ok: false,
        status: "REVOKED_CODE",
        algorithm: preCheck.algorithm,
        isClassical: preCheck.isClassical,
        product: preCheck.product,
        reason: `Produk ditarik pabrik atau dilaporkan hilang: ${matchedCatalog.revokedReason || "Tag berstatus REVOKED."}`
      };
    } else if (preCheck.ok && preCheck.status === "AUTHENTIC" && recordClaim) {
      const committed = integrityGuard.verifyProductCode({
        code: rawCode,
        key,
        recordClaim: true
      });
      finalResult = committed;

      markCatalogProductClaimed(registry.products, rawCode, committed.claimedAt, actor);
      if (recordIncident) {
        addProductToBuyerCollection(
          registry.buyerCollections,
          actor,
          committed.product,
          committed.algorithm,
          committed.claimedAt,
          rawCode
        );
      }
    } else if (preCheck.status === "CLONED_CODE" && recordIncident) {
      appendCatalogLifecycleEvent(
        registry.products,
        rawCode,
        preCheck.product,
        preCheck.algorithm,
        "PERCOBAAN_KLONING",
        actor,
        "Terdeteksi verifikasi ulang pada kode yang sudah diklaim."
      );
    }

    if (recordIncident && INCIDENT_THREAT_TYPES.has(finalResult.status)) {
      const incident = createSecurityIncident({
        buyerAccount: actor,
        threatType: finalResult.status,
        product: finalResult.product,
        rawCode
      });
      registry.securityIncidents.push(incident);
      uiState.lastIncidentId = incident.id;
    } else if (recordIncident) {
      uiState.lastIncidentId = null;
    }

    return finalResult;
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
      masterKey: elements.adminKeyInput.value,
      actor: uiState.session.username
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
      count: 5,
      actor: uiState.session.username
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

    const result = executeVerificationFlow({
      rawCode: elements.labTamperInput.value,
      key: elements.labTestKeyInput.value,
      actor: uiState.session.username,
      recordClaim: true,
      recordIncident: false
    });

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
    const buyerAccount = uiState.session?.username || "pembeli";

    const result = executeVerificationFlow({
      rawCode,
      key: keyToUse,
      actor: buyerAccount,
      recordClaim: true,
      recordIncident: true
    });

    uiState.lastBuyerVerifyResult = result;
    registry.verificationHistory.push({
      status: result.status,
      summary: result.product
        ? `${result.product.name} (${result.product.serial})`
        : result.reason,
      checkedAt: Date.now()
    });

    if (elements.sellerStoreInput) {
      const matchedSource =
        uiState.lastIncidentId &&
        uiState.lastCopiedListing &&
        uiState.lastCopiedListing.tagCode === String(rawCode ?? "").trim()
          ? uiState.lastCopiedListing.storeName
          : "";
      elements.sellerStoreInput.value = matchedSource;
    }
    if (elements.sellerNoteInput) {
      elements.sellerNoteInput.value = "";
    }
    if (elements.sellerReportFeedback) {
      elements.sellerReportFeedback.textContent = "";
    }

    persistAllState();
    renderBuyerViews();
  }

  function handleSubmitSellerReport() {
    if (!uiState.lastIncidentId || !elements.sellerStoreInput) {
      return;
    }

    const storeName = elements.sellerStoreInput.value;
    const note = elements.sellerNoteInput ? elements.sellerNoteInput.value : "";
    const submitted = submitSellerReport(
      registry.securityIncidents,
      uiState.lastIncidentId,
      storeName,
      note
    );

    if (!submitted.ok) {
      renderValidationMessage(elements.sellerReportFeedback, false, submitted.reason);
      return;
    }

    persistAllState();
    renderValidationMessage(
      elements.sellerReportFeedback,
      true,
      `Laporan toko "${submitted.incident.sellerReport.storeName}" tercatat dan diteruskan ke Admin.`
    );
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

    const resetResult = resetRegistryToSeed();
    Object.assign(registry, resetResult.state);
    integrityGuard.hydrateClaimedTokens(registry.claimedTokens);

    uiState.lastGeneratedRecord = registry.products[0] ?? null;
    uiState.lastAvalancheSummary = computeLatestAvalancheText(
      registry.products,
      registry.activeAlgorithm
    );
    uiState.lastBruteForceResult = null;
    uiState.lastLabVerifyResult = null;
    uiState.lastBuyerVerifyResult = null;
    uiState.lastIncidentId = null;
    uiState.marketplaceExtrasKey = registry.activeBrandKey;
    uiState.marketplaceExtras = createMarketplaceSimulationExtras(registry.activeBrandKey);
    uiState.selectedShopListingId = "";

    elements.labTamperInput.value = uiState.lastGeneratedRecord?.code || "";
    elements.buyerCodeInput.value = "";
    if (elements.catalogSearchInput) {
      elements.catalogSearchInput.value = "";
    }
    if (elements.catalogCategoryFilter) {
      elements.catalogCategoryFilter.value = "ALL";
    }

    syncAdminControlsFromRegistry();
    updateHeaderStatus();
    renderAdminViews();
    elements.storagePreview.textContent = inspectRegistryRaw();
  }

  // Event Binding: Login & Logout
  bindEvent(elements.btnFillAdmin, "click", () => {
    const adminAcc = DEMO_ACCOUNTS.find((acc) => acc.role === ROLES.ADMIN);
    if (adminAcc) {
      elements.loginUsername.value = adminAcc.username;
      elements.loginPassword.value = adminAcc.password;
      elements.loginError.classList.add("is-hidden");
    }
  });

  bindEvent(elements.btnFillBuyer, "click", () => {
    const buyerAcc = DEMO_ACCOUNTS.find((acc) => acc.role === ROLES.BUYER);
    if (buyerAcc) {
      elements.loginUsername.value = buyerAcc.username;
      elements.loginPassword.value = buyerAcc.password;
      elements.loginError.classList.add("is-hidden");
    }
  });

  bindEvent(elements.loginForm, "submit", (event) => {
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

  bindEvent(elements.btnLogout, "click", () => {
    logoutSession();
    uiState.session = null;
    uiState.lastBuyerVerifyResult = null;
    uiState.lastIncidentId = null;
    uiState.selectedShopListingId = "";
    uiState.activeDetailListing = null;
    uiState.lastCopiedListing = null;
    switchActiveRoleView();
  });

  // Event Binding: Admin Tabs
  bindEvent(elements.tabBtnGenerator, "click", () => switchAdminTab("generator"));
  bindEvent(elements.tabBtnCatalog, "click", () => switchAdminTab("catalog"));
  bindEvent(elements.tabBtnLab, "click", () => switchAdminTab("lab"));

  // Event Binding: Admin Tab 1 (Generator)
  bindEvent(elements.presetContainer, "click", (event) => {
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

  bindEvent(elements.cipherSelect, "change", handleCipherModeChange);
  bindEvent(elements.adminKeyInput, "input", validateAdminKeyInput);
  bindEvent(elements.btnSaveKey, "click", handleSaveBrandKey);
  bindEvent(elements.btnGenerateCode, "click", handleGenerateSingleProduct);
  bindEvent(elements.btnGenerateBatch, "click", handleGenerateFiveBatch);
  bindEvent(elements.btnCopyTagCode, "click", () => {
    copyTextWithFeedback(uiState.lastGeneratedRecord?.code || "", elements.copyFeedback);
  });

  // Event Binding: Admin Tab 2 (Catalog, Filter, Revoke, Storage)
  bindEvent(elements.catalogSearchInput, "input", renderCatalogAndIncidents);
  bindEvent(elements.catalogCategoryFilter, "change", renderCatalogAndIncidents);

  bindEvent(elements.catalogTableBody, "click", (event) => {
    const copyBtn = event.target.closest("button[data-copy-code]");
    if (copyBtn) {
      const code = copyBtn.getAttribute("data-copy-code") || "";
      copyTextWithFeedback(code, null);
      const prevText = copyBtn.textContent;
      copyBtn.textContent = "Tersalin";
      setTimeout(() => {
        copyBtn.textContent = prevText;
      }, 1500);
      return;
    }

    const revokeBtn = event.target.closest("button[data-revoke-id]");
    if (revokeBtn) {
      const productId = revokeBtn.getAttribute("data-revoke-id") || "";
      const outcome = toggleRevokeProduct(
        registry.products,
        productId,
        "Tag ditarik oleh Admin Pabrik.",
        uiState.session
      );
      if (outcome.ok) {
        persistAllState();
        renderCatalogAndIncidents();
      }
    }
  });

  bindEvent(elements.btnInspectStorage, "click", () => {
    elements.storagePreview.textContent = inspectRegistryRaw();
  });
  bindEvent(elements.btnExportJson, "click", handleExportJson);
  bindEvent(elements.btnImportJson, "click", () => {
    elements.importFileInput.value = "";
    elements.importFileInput.click();
  });
  bindEvent(elements.importFileInput, "change", handleImportJsonFile);
  bindEvent(elements.btnResetData, "click", handleResetAllData);

  // Event Binding: Admin Tab 3 (Audit Keamanan Cipher)
  bindEvent(elements.btnLabFreq, "click", refreshLabAnalytics);
  bindEvent(elements.btnLabBruteforce, "click", handleLabBruteForce);
  bindEvent(elements.btnLabLoadLatest, "click", () => {
    const latest = registry.products[registry.products.length - 1];
    if (latest) {
      elements.labTamperInput.value = latest.code;
    }
  });
  bindEvent(elements.btnLabTamper, "click", () => handleLabTamper(1));
  bindEvent(elements.btnLabTamper47, "click", () => handleLabTamper(47));
  bindEvent(elements.btnLabVerify, "click", handleLabRunVerify);

  // Event Binding: Buyer Portal (E-Commerce Storefront, Detail Modal, Verify, Seller Report, Print)
  bindEvent(elements.buyerShopCategoryFilter, "change", renderBuyerViews);

  bindEvent(elements.buyerShopGrid, "click", (event) => {
    const detailBtn = event.target.closest("button[data-shop-detail-id]");
    if (!detailBtn) {
      return;
    }

    const listingId = detailBtn.getAttribute("data-shop-detail-id") || "";
    const listing = getActiveMarketplaceListings(false).find(
      (entry) => entry.listingId === listingId
    );
    if (!listing) {
      return;
    }

    uiState.selectedShopListingId = listing.listingId;
    uiState.activeDetailListing = listing;
    renderBuyerViews();
  });

  bindEvent(elements.buyerDetailClose, "click", closeBuyerDetailModal);
  bindEvent(elements.buyerDetailModal, "click", (event) => {
    if (event.target === elements.buyerDetailModal) {
      closeBuyerDetailModal();
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && uiState.activeDetailListing) {
      closeBuyerDetailModal();
    }
  });

  bindEvent(elements.btnCopyDetailTag, "click", async () => {
    const activeListing = uiState.activeDetailListing;
    if (!activeListing || !activeListing.tagCode) {
      return;
    }

    await copyTextWithFeedback(activeListing.tagCode, null);
    uiState.lastCopiedListing = activeListing;

    if (elements.detailCopyFeedback) {
      elements.detailCopyFeedback.textContent =
        "Kode produk berhasil disalin! Tutup detail lalu tempel di kolom 'Kode Label Tag QR' untuk cek keaslian.";
    }
    if (elements.buyerShopStatusNote) {
      elements.buyerShopStatusNote.textContent = `Kode dari "${activeListing.storeName}" (${activeListing.title}) disalin. Tempel di kolom verifikasi di bawah untuk mengecek keasliannya.`;
    }
  });

  bindEvent(elements.btnVerifyCode, "click", handleBuyerVerify);
  bindEvent(elements.btnClearBuyer, "click", () => {
    elements.buyerCodeInput.value = "";
    uiState.lastBuyerVerifyResult = null;
    uiState.lastIncidentId = null;
    uiState.selectedShopListingId = "";
    uiState.lastCopiedListing = null;
    if (elements.buyerShopStatusNote) {
      elements.buyerShopStatusNote.textContent =
        "Klik \"Lihat Detail Produk\" pada etalase untuk melihat deskripsi & menyalin kode produk.";
    }
    if (elements.sellerReportFeedback) {
      elements.sellerReportFeedback.textContent = "";
    }
    renderBuyerViews();
  });
  bindEvent(elements.btnBuyerResetKey, "click", syncBuyerKeyToBrand);
  bindEvent(elements.btnSubmitSellerReport, "click", handleSubmitSellerReport);
  bindEvent(elements.btnPrintCertificate, "click", () => {
    if (typeof window.print === "function") {
      window.print();
    }
  });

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
