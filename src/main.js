/**
 * @fileoverview Entry point aplikasi CipherChat. Menghubungkan kontrak DOM (`domContract.js`)
 * dengan modul kriptografi, keamanan, Helpdesk Bot, transport MITM, dan penyimpanan.
 */

import { createBotEngine } from "./core/botEngine.js";
import {
  clearEncryptedPackets,
  exportPacketsAsJson,
  inspectStorageRaw,
  loadEncryptedPackets,
  parseImportedPacketsJson,
  saveEncryptedPackets
} from "./core/storageAdapter.js";
import { createTransportAdapter } from "./core/transportAdapter.js";
import { charToIndex, indexToChar, isPrintableAsciiChar, safeMod } from "./crypto/charset.js";
import {
  CIPHER_MODES,
  DEFAULT_KEYS,
  decryptWithMode,
  encryptWithMode,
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
  renderBotLog,
  renderBruteForceOutput,
  renderChatHistory,
  renderFrequencyChart,
  renderLeakAlert,
  renderSecurityBadge,
  renderSnifferLog,
  renderStoragePreview,
  renderValidationNotice
} from "./ui/renderer.js";

const MAX_MESSAGE_LENGTH = 1000;

const TRAFFIC_SAMPLE_MESSAGES = [
  "/saldo",
  "/simpan PIN-8821 Rp500.000",
  "/tiket #402",
  "/simpan PIN-4490 Rp1.250.000",
  "/vault"
];

function initializeApp() {
  const elements = resolveDomElements(document);
  const botEngine = createBotEngine();
  const integrityGuard = createIntegrityGuard();
  const transport = createTransportAdapter({ simulatedDelayMs: 15 });

  const state = {
    chatEntries: [],
    botLogEntries: [],
    lastSecurityStatus: "IDLE",
    lastBruteForceResult: null,
    lastBruteForceAlgorithm: CIPHER_MODES.CAESAR
  };

  function getActiveAlgorithm() {
    return elements.cipherSelect.value;
  }

  function updateCharCounter() {
    const length = elements.chatInput.value.length;
    elements.charCounter.textContent = `${length} / ${MAX_MESSAGE_LENGTH} karakter`;
  }

  function updateClientKeyValidation() {
    const validation = validateKeyForMode(getActiveAlgorithm(), elements.clientKeyInput.value);
    renderValidationNotice(elements.clientKeyValidation, validation.valid, validation.message);
    return validation;
  }

  function refreshSnifferControls() {
    const hasPending = transport.hasPendingPacket();
    const pending = transport.getPendingPacket();
    const hasClientPacket = transport.getLastClientPacket() !== null;

    elements.snifferPayloadInput.readOnly = !hasPending;
    elements.btnTamperHint.disabled = !hasPending;
    elements.btnForwardPacket.disabled = !hasPending;
    elements.btnReplayPacket.disabled = !hasClientPacket || hasPending;

    if (hasPending && pending) {
      elements.snifferStatus.textContent = `INTERCEPTED — ${pending.packetId} (${pending.algorithm}) tertahan, siap di-tamper atau Forward`;
    } else if (transport.isInterceptEnabled()) {
      elements.snifferStatus.textContent = "ARMED — Mode Intercept aktif, paket CLIENT -> BOT berikutnya akan ditahan";
    } else {
      elements.snifferStatus.textContent = "PASSIVE — Kanal langsung meneruskan paket";
    }
  }

  function refreshAnalytics(overrideLatestClientPacket = null) {
    const allPackets = transport.getCapturedPackets();
    const analysisAlgorithm = overrideLatestClientPacket
      ? overrideLatestClientPacket.algorithm
      : getActiveAlgorithm();

    const modePackets = allPackets.filter((packet) => packet.algorithm === analysisAlgorithm);
    const ciphertexts = modePackets.map((packet) => packet.ciphertext);
    if (overrideLatestClientPacket) {
      ciphertexts.push(overrideLatestClientPacket.ciphertext);
    }

    const analysis = analyzeCiphertextTraffic(ciphertexts);
    renderFrequencyChart(elements.freqChartContainer, analysis, analysisAlgorithm);
    elements.entropyValue.textContent =
      analysis.totalChars > 0
        ? `${analysis.entropyBits.toFixed(3)} bit/karakter`
        : "0.000 bit/karakter";

    const clientPackets = modePackets.filter((packet) => packet.direction === "CLIENT_TO_BOT");
    if (overrideLatestClientPacket) {
      clientPackets.push(overrideLatestClientPacket);
    }

    if (clientPackets.length >= 2) {
      const prev = clientPackets[clientPackets.length - 2].ciphertext;
      const curr = clientPackets[clientPackets.length - 1].ciphertext;
      const avalanche = calculateAvalancheRate(prev, curr);
      elements.avalancheValue.textContent = avalanche.comparable
        ? `${avalanche.percentage.toFixed(1)}% (${avalanche.changedChars}/${avalanche.maxLength} kar)`
        : "--";
    } else {
      elements.avalancheValue.textContent = "-- (kirim min. 2 pesan)";
    }

    const inspectedPacket =
      overrideLatestClientPacket ||
      modePackets[modePackets.length - 1] ||
      allPackets[allPackets.length - 1];
    if (inspectedPacket) {
      const leakReport = detectFormatLeakage(inspectedPacket.ciphertext, inspectedPacket.algorithm);
      renderLeakAlert(elements.snifferLeakAlert, leakReport);
    } else {
      renderLeakAlert(elements.snifferLeakAlert, {
        hasLeak: false,
        summary: "Belum ada payload untuk diinspeksi."
      });
    }
  }

  function refreshAllViews(overridePendingPacket = null) {
    renderChatHistory(elements.chatHistory, state.chatEntries);
    renderSnifferLog(elements.snifferLog, transport.getCapturedPackets());
    renderBotLog(elements.botLog, state.botLogEntries);
    renderSecurityBadge(elements.botSecurityBadge, state.lastSecurityStatus);
    renderBruteForceOutput(
      elements.bruteforceOutput,
      state.lastBruteForceResult,
      state.lastBruteForceAlgorithm
    );
    refreshSnifferControls();
    refreshAnalytics(overridePendingPacket);
  }

  function persistCapturedPackets() {
    saveEncryptedPackets(transport.getCapturedPackets());
  }

  async function processBotDelivery(inboundPacket) {
    const botKey = elements.botKeyInput.value;
    const verification = integrityGuard.verifyAndDecrypt({
      algorithm: inboundPacket.algorithm,
      ciphertext: inboundPacket.ciphertext,
      key: botKey
    });

    state.lastSecurityStatus = verification.status;
    transport.updateCapturedPacketStatus(inboundPacket.packetId, verification.status);
    persistCapturedPackets();

    state.botLogEntries.push({
      status: verification.status,
      packetId: inboundPacket.packetId,
      message: verification.reason,
      timestamp: Date.now()
    });

    if (!verification.ok) {
      state.chatEntries.push({
        sender: "SYSTEM",
        text: `[DITOLAK BOT · ${verification.status}] ${verification.reason}`,
        algorithm: inboundPacket.algorithm,
        status: verification.status,
        timestamp: Date.now()
      });
      refreshAllViews();
      return;
    }

    const botResponse = botEngine.processCommand(verification.plaintext);
    state.botLogEntries.push({
      status: "PROCESSED",
      packetId: inboundPacket.packetId,
      message: `Perintah ${botResponse.command} diproses; menyiapkan balasan terenkripsi (${inboundPacket.algorithm}).`,
      timestamp: Date.now()
    });

    const encryptedReply = encryptWithMode(
      inboundPacket.algorithm,
      botResponse.reply,
      botKey
    );

    if (!encryptedReply.ok) {
      state.chatEntries.push({
        sender: "SYSTEM",
        text: `Bot gagal mengenkripsi balasan: ${encryptedReply.reason}`,
        timestamp: Date.now()
      });
      refreshAllViews();
      return;
    }

    const replyDelivery = await transport.sendPacket({
      direction: "BOT_TO_CLIENT",
      algorithm: inboundPacket.algorithm,
      ciphertext: encryptedReply.ciphertext,
      timestamp: encryptedReply.timestamp
    });

    const clientDecrypt = decryptWithMode(
      replyDelivery.packet.algorithm,
      replyDelivery.packet.ciphertext,
      elements.clientKeyInput.value
    );

    transport.updateCapturedPacketStatus(
      replyDelivery.packet.packetId,
      clientDecrypt.ok ? "VERIFIED" : clientDecrypt.status
    );
    persistCapturedPackets();

    if (clientDecrypt.ok) {
      state.chatEntries.push({
        sender: "BOT",
        text: clientDecrypt.plaintext,
        algorithm: replyDelivery.packet.algorithm,
        status: verification.status,
        timestamp: replyDelivery.packet.timestamp
      });
    } else {
      state.chatEntries.push({
        sender: "SYSTEM",
        text: `[KLIEN GAGAL DEKRIPSI BALASAN · ${clientDecrypt.status}] ${clientDecrypt.reason || "Kunci klien tidak cocok dengan kunci Bot."}`,
        algorithm: replyDelivery.packet.algorithm,
        status: clientDecrypt.status,
        timestamp: replyDelivery.packet.timestamp
      });
    }

    refreshAllViews();
  }

  async function sendClientMessage(rawMessage) {
    if (transport.hasPendingPacket()) {
      renderValidationNotice(
        elements.clientKeyValidation,
        false,
        "Paket masih tertahan di Sniffer. Klik Forward Packet sebelum mengirim pesan baru."
      );
      return false;
    }

    const message = String(rawMessage ?? "");
    if (message.trim().length === 0) {
      renderValidationNotice(
        elements.clientKeyValidation,
        false,
        "Pesan tidak boleh kosong."
      );
      return false;
    }

    if (message.length > MAX_MESSAGE_LENGTH) {
      renderValidationNotice(
        elements.clientKeyValidation,
        false,
        `Pesan melebihi batas maksimal ${MAX_MESSAGE_LENGTH} karakter.`
      );
      return false;
    }

    const keyValidation = updateClientKeyValidation();
    if (!keyValidation.valid) {
      return false;
    }

    const algorithm = getActiveAlgorithm();
    const clientKey = elements.clientKeyInput.value;
    const encrypted = encryptWithMode(algorithm, message, clientKey);

    if (!encrypted.ok) {
      renderValidationNotice(
        elements.clientKeyValidation,
        false,
        encrypted.reason || "Gagal mengenkripsi pesan."
      );
      return false;
    }

    state.chatEntries.push({
      sender: "CLIENT",
      text: message,
      algorithm,
      status: transport.isInterceptEnabled() ? "INTERCEPTED" : "SENT",
      timestamp: encrypted.timestamp
    });

    const transmission = await transport.sendPacket({
      direction: "CLIENT_TO_BOT",
      algorithm,
      ciphertext: encrypted.ciphertext,
      timestamp: encrypted.timestamp
    });

    if (transmission.intercepted) {
      elements.snifferPayloadInput.value = transmission.packet.ciphertext;
      refreshAllViews(transmission.packet);
      return true;
    }

    persistCapturedPackets();
    await processBotDelivery(transmission.packet);
    return true;
  }

  function handleCipherSelectionChange() {
    if (!transport.hasPendingPacket()) {
      const nextAlgorithm = getActiveAlgorithm();
      const previousClientKey = elements.clientKeyInput.value;
      const previousBotKey = elements.botKeyInput.value;
      const defaultValueSet = new Set(Object.values(DEFAULT_KEYS));

      if (defaultValueSet.has(previousClientKey)) {
        const nextDefault = DEFAULT_KEYS[nextAlgorithm];
        elements.clientKeyInput.value = nextDefault;
        if (defaultValueSet.has(previousBotKey) && previousBotKey === previousClientKey) {
          elements.botKeyInput.value = nextDefault;
        }
      }
    }

    updateClientKeyValidation();
    refreshAnalytics(transport.getPendingPacket());
  }

  function handleTamperHint() {
    const pending = transport.getPendingPacket();
    if (!pending) {
      return;
    }

    const currentPayload = elements.snifferPayloadInput.value;
    if (currentPayload.length === 0) {
      return;
    }

    let targetIndex = 0;
    if (pending.algorithm === CIPHER_MODES.DYNAMIC_SUB && currentPayload.length >= 9) {
      targetIndex = Math.min(
        currentPayload.length - 1,
        8 + Math.floor((currentPayload.length - 8) / 2)
      );
    } else {
      targetIndex = Math.floor(currentPayload.length / 2);
    }

    const originalChar = currentPayload[targetIndex];
    const replacementChar = mutateSingleCharacter(originalChar);
    const mutatedPayload =
      currentPayload.slice(0, targetIndex) +
      replacementChar +
      currentPayload.slice(targetIndex + 1);

    elements.snifferPayloadInput.value = mutatedPayload;
    elements.snifferStatus.textContent = `TAMPERED IN EDITOR — Indeks ${targetIndex} (${pending.algorithm === CIPHER_MODES.DYNAMIC_SUB ? "encBody" : "payload"}) diubah '${originalChar}' -> '${replacementChar}'. Klik Forward Packet.`;
  }

  async function handleForwardPending() {
    const forwarded = await transport.forwardPendingPacket(elements.snifferPayloadInput.value);
    if (!forwarded.ok) {
      elements.snifferStatus.textContent = forwarded.reason || "Gagal meneruskan paket.";
      return;
    }

    elements.snifferPayloadInput.value = "";
    persistCapturedPackets();
    await processBotDelivery(forwarded.packet);
  }

  async function handleReplayPacket() {
    if (transport.hasPendingPacket()) {
      elements.snifferStatus.textContent = "Teruskan paket tertahan terlebih dahulu sebelum melakukan Replay.";
      return;
    }

    const snapshot = transport.createReplayPacketSnapshot();
    if (!snapshot.ok) {
      elements.snifferStatus.textContent = snapshot.reason;
      return;
    }

    const replayedTransmission = await transport.sendPacket({
      direction: "CLIENT_TO_BOT",
      algorithm: snapshot.packet.algorithm,
      ciphertext: snapshot.packet.ciphertext,
      timestamp: snapshot.packet.timestamp,
      replayed: true
    });

    persistCapturedPackets();
    await processBotDelivery(replayedTransmission.packet);
  }

  async function handleSendFiveSamples() {
    if (transport.isInterceptEnabled() || transport.hasPendingPacket()) {
      renderValidationNotice(
        elements.clientKeyValidation,
        false,
        "Nonaktifkan Mode Intercept dan selesaikan paket tertahan sebelum mengirim 5x sampel trafik."
      );
      return;
    }

    const validation = updateClientKeyValidation();
    if (!validation.valid) {
      return;
    }

    elements.btnSample5x.disabled = true;
    try {
      for (const sampleText of TRAFFIC_SAMPLE_MESSAGES) {
        await sendClientMessage(sampleText);
      }
      refreshAnalytics();
    } finally {
      elements.btnSample5x.disabled = false;
    }
  }

  function handleRunBruteForce() {
    const packets = transport.getCapturedPackets();
    const pending = transport.getPendingPacket();
    const targetPacket =
      pending ||
      transport.getLastClientPacket() ||
      packets[packets.length - 1] ||
      null;

    if (!targetPacket) {
      state.lastBruteForceResult = null;
      renderBruteForceOutput(elements.bruteforceOutput, null);
      return;
    }

    state.lastBruteForceAlgorithm = targetPacket.algorithm;
    state.lastBruteForceResult = runCaesarBruteForce(targetPacket.ciphertext);
    renderBruteForceOutput(
      elements.bruteforceOutput,
      state.lastBruteForceResult,
      state.lastBruteForceAlgorithm
    );
  }

  function handleExportJson() {
    const packets = transport.getCapturedPackets();
    const jsonContent = exportPacketsAsJson(packets);
    renderStoragePreview(elements.storagePreview, jsonContent);

    const blob = new Blob([jsonContent], { type: "application/json" });
    const downloadUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = `cipherchat-packets-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(downloadUrl);
  }

  async function handleImportFileSelection(event) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }

    try {
      const text = await file.text();
      const imported = parseImportedPacketsJson(text);
      if (!imported.ok) {
        renderStoragePreview(elements.storagePreview, `ERROR IMPORT: ${imported.reason}`);
        state.botLogEntries.push({
          status: "IMPORT_ERROR",
          message: imported.reason,
          timestamp: Date.now()
        });
        renderBotLog(elements.botLog, state.botLogEntries);
        return;
      }

      transport.hydratePackets(imported.packets);
      integrityGuard.resetReplayCache();
      rehydrateReplayTokensFromPackets(imported.packets);
      persistCapturedPackets();
      rebuildChatPreviewFromPackets(imported.packets);
      renderStoragePreview(elements.storagePreview, inspectStorageRaw());
      refreshAllViews();
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      renderStoragePreview(elements.storagePreview, `ERROR IMPORT: ${reason}`);
    }
  }

  function handleClearStorage() {
    clearEncryptedPackets();
    transport.clearPackets();
    integrityGuard.resetReplayCache();
    botEngine.resetState();
    state.chatEntries = [];
    state.botLogEntries = [];
    state.lastSecurityStatus = "IDLE";
    state.lastBruteForceResult = null;
    elements.snifferPayloadInput.value = "";
    renderStoragePreview(elements.storagePreview, inspectStorageRaw());
    refreshAllViews();
  }

  function rehydrateReplayTokensFromPackets(packets) {
    const botKey = elements.botKeyInput.value;
    for (const packet of packets) {
      if (
        packet.direction === "CLIENT_TO_BOT" &&
        packet.algorithm === CIPHER_MODES.DYNAMIC_SUB &&
        packet.status === "VERIFIED"
      ) {
        integrityGuard.verifyAndDecrypt({
          algorithm: packet.algorithm,
          ciphertext: packet.ciphertext,
          key: botKey
        });
      }
    }
  }

  function rebuildChatPreviewFromPackets(packets) {
    const activeKey = elements.clientKeyInput.value;
    const restoredChat = [];

    for (const packet of packets) {
      const attempt = decryptWithMode(packet.algorithm, packet.ciphertext, activeKey);
      const sender = packet.direction === "CLIENT_TO_BOT" ? "CLIENT" : "BOT";
      restoredChat.push({
        sender: attempt.ok ? sender : "SYSTEM",
        text: attempt.ok
          ? attempt.plaintext
          : `[Ciphertext tersimpan (${packet.packetId}) — tidak dapat didekripsi dengan kunci aktif saat ini]`,
        algorithm: packet.algorithm,
        status: packet.status,
        timestamp: packet.timestamp
      });
    }

    state.chatEntries = restoredChat;
  }

  function hydrateInitialStorage() {
    const loaded = loadEncryptedPackets();
    if (loaded.recoveredFromCorruption) {
      state.botLogEntries.push({
        status: "STORAGE_RECOVERED",
        message: loaded.reason,
        timestamp: Date.now()
      });
      renderStoragePreview(elements.storagePreview, `PEMULIHAN AMAN: ${loaded.reason}`);
    }

    if (loaded.packets.length > 0) {
      transport.hydratePackets(loaded.packets);
      rehydrateReplayTokensFromPackets(loaded.packets);
      rebuildChatPreviewFromPackets(loaded.packets);
      renderStoragePreview(elements.storagePreview, inspectStorageRaw());
    }
  }

  // Binding Event Listeners
  elements.cipherSelect.addEventListener("change", handleCipherSelectionChange);
  elements.clientKeyInput.addEventListener("input", updateClientKeyValidation);
  elements.chatInput.addEventListener("input", updateCharCounter);
  elements.chatInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      handleSendAction();
    }
  });

  async function handleSendAction() {
    const text = elements.chatInput.value;
    const sent = await sendClientMessage(text);
    if (sent) {
      elements.chatInput.value = "";
      updateCharCounter();
    }
  }

  elements.btnSend.addEventListener("click", handleSendAction);
  elements.btnSample5x.addEventListener("click", handleSendFiveSamples);

  elements.quickCmdContainer.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-command]");
    if (!button) {
      return;
    }
    const commandText = button.getAttribute("data-command") || "";
    elements.chatInput.value = commandText;
    updateCharCounter();
    handleSendAction();
  });

  elements.interceptToggle.addEventListener("change", () => {
    transport.setInterceptEnabled(elements.interceptToggle.checked);
    refreshSnifferControls();
  });

  elements.btnTamperHint.addEventListener("click", handleTamperHint);
  elements.btnForwardPacket.addEventListener("click", handleForwardPending);
  elements.btnReplayPacket.addEventListener("click", handleReplayPacket);
  elements.btnRunFreq.addEventListener("click", () => refreshAnalytics());
  elements.btnRunBruteforce.addEventListener("click", handleRunBruteForce);

  elements.btnSyncKeys.addEventListener("click", () => {
    elements.botKeyInput.value = elements.clientKeyInput.value;
    state.botLogEntries.push({
      status: "KEY_SYNCED",
      message: "Kunci Bot disamakan dengan kunci Client saat ini.",
      timestamp: Date.now()
    });
    renderBotLog(elements.botLog, state.botLogEntries);
  });

  elements.btnInspectStorage.addEventListener("click", () => {
    renderStoragePreview(elements.storagePreview, inspectStorageRaw());
  });
  elements.btnExportJson.addEventListener("click", handleExportJson);
  elements.btnImportJson.addEventListener("click", () => {
    elements.importFileInput.value = "";
    elements.importFileInput.click();
  });
  elements.importFileInput.addEventListener("change", handleImportFileSelection);
  elements.btnClearStorage.addEventListener("click", handleClearStorage);

  // Inisialisasi state awal
  hydrateInitialStorage();
  updateClientKeyValidation();
  updateCharCounter();
  refreshAllViews();
}

function mutateSingleCharacter(char) {
  if (isPrintableAsciiChar(char)) {
    const nextIndex = safeMod(charToIndex(char) + 1, 95);
    return indexToChar(nextIndex);
  }
  return char === "X" ? "Y" : "X";
}

document.addEventListener("DOMContentLoaded", initializeApp);
