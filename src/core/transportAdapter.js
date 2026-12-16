/**
 * @fileoverview Adapter simulasi jaringan & MITM Intercept (async, siap diganti WebSocket).
 * Menyimpan snapshot metadata paket independen saat Intercept agar perubahan dropdown
 * atau kunci UI sebelum Forward tidak memengaruhi paket tertahan (SYS-08).
 */

import { createPacketEnvelope } from "../crypto/cipherFactory.js";

/**
 * Membuat instance Transport Adapter untuk mengatur pengiriman, intercept, tamper, dan replay.
 *
 * @param {{ simulatedDelayMs?: number }} [options] Pengaturan latensi simulasi.
 * @returns {object} API Transport Adapter.
 */
export function createTransportAdapter(options = {}) {
  const simulatedDelayMs = Number.isFinite(options.simulatedDelayMs) ? options.simulatedDelayMs : 25;

  let interceptEnabled = false;
  let packetCounter = 0;
  let pendingPacket = null;
  let capturedPackets = [];

  function setInterceptEnabled(enabled) {
    interceptEnabled = Boolean(enabled);
  }

  function isInterceptEnabled() {
    return interceptEnabled;
  }

  function hasPendingPacket() {
    return pendingPacket !== null;
  }

  function getPendingPacket() {
    return pendingPacket ? { ...pendingPacket } : null;
  }

  function getCapturedPackets() {
    return capturedPackets.map((packet) => ({ ...packet }));
  }

  function getLastClientPacket() {
    for (let index = capturedPackets.length - 1; index >= 0; index -= 1) {
      if (capturedPackets[index].direction === "CLIENT_TO_BOT") {
        return { ...capturedPackets[index] };
      }
    }
    return null;
  }

  function hydratePackets(persistedPackets) {
    capturedPackets = Array.isArray(persistedPackets)
      ? persistedPackets.map((packet) => ({ ...packet }))
      : [];
    packetCounter = capturedPackets.length;
  }

  function clearPackets() {
    pendingPacket = null;
    capturedPackets = [];
    packetCounter = 0;
  }

  function nextPacketId() {
    packetCounter += 1;
    return `PKT-${String(packetCounter).padStart(4, "0")}`;
  }

  /**
   * Mengirim paket melalui kanal jaringan simulasi.
   * Jika mode Intercept aktif pada trafik CLIENT_TO_BOT, paket ditahan sebagai snapshot
   * independen sampai `forwardPendingPacket` dipanggil.
   *
   * @param {{
   *   direction: "CLIENT_TO_BOT"|"BOT_TO_CLIENT",
   *   algorithm: string,
   *   ciphertext: string,
   *   timestamp?: number,
   *   replayed?: boolean
   * }} payload Paket keluar.
   * @returns {Promise<{
   *   intercepted: boolean,
   *   packet: object
   * }>} Status transmisi paket.
   */
  async function sendPacket({
    direction,
    algorithm,
    ciphertext,
    timestamp = Date.now(),
    replayed = false
  }) {
    await waitAsync(simulatedDelayMs);

    const packet = createPacketEnvelope({
      packetId: nextPacketId(),
      direction,
      algorithm,
      ciphertext,
      timestamp,
      status: interceptEnabled && direction === "CLIENT_TO_BOT" && !replayed
        ? "INTERCEPTED"
        : "DELIVERED",
      tampered: false,
      replayed
    });

    if (interceptEnabled && direction === "CLIENT_TO_BOT" && !replayed) {
      pendingPacket = { ...packet };
      return {
        intercepted: true,
        packet: { ...pendingPacket }
      };
    }

    capturedPackets.push({ ...packet });
    return {
      intercepted: false,
      packet: { ...packet }
    };
  }

  /**
   * Meneruskan paket tertahan menggunakan snapshot metadata awal (`algorithm`, `packetId`,
   * `timestamp`) yang independen dari state dropdown/kunci saat ini.
   *
   * @param {string} editedCiphertext Isi ciphertext dari kotak editor Sniffer.
   * @returns {Promise<{ ok: boolean, packet?: object, reason?: string }>} Paket yang diteruskan.
   */
  async function forwardPendingPacket(editedCiphertext) {
    if (pendingPacket === null) {
      return {
        ok: false,
        reason: "Tidak ada paket tertahan untuk diteruskan."
      };
    }

    await waitAsync(simulatedDelayMs);

    const nextCiphertext = String(editedCiphertext ?? "");
    const wasTampered = nextCiphertext !== pendingPacket.ciphertext;

    const forwardedPacket = {
      ...pendingPacket,
      ciphertext: nextCiphertext,
      tampered: wasTampered,
      status: wasTampered ? "FORWARDED_TAMPERED" : "FORWARDED"
    };

    pendingPacket = null;
    capturedPackets.push({ ...forwardedPacket });

    return {
      ok: true,
      packet: { ...forwardedPacket }
    };
  }

  /**
   * Menandai status akhir paket di log sniffer setelah diproses oleh Bot/IntegrityGuard.
   *
   * @param {string} packetId ID paket yang diperbarui.
   * @param {string} finalStatus Status akhir (`VERIFIED`, `INVALID_KEY`, dll).
   */
  function updateCapturedPacketStatus(packetId, finalStatus) {
    const target = capturedPackets.find((entry) => entry.packetId === packetId);
    if (target) {
      target.status = finalStatus;
    }
  }

  /**
   * Menyiapkan duplikat eksak dari paket klien terakhir untuk uji Replay Attack.
   *
   * @returns {{ ok: boolean, packet?: object, reason?: string }} Snapshot paket untuk diulang.
   */
  function createReplayPacketSnapshot() {
    const lastClient = getLastClientPacket();
    if (!lastClient) {
      return {
        ok: false,
        reason: "Belum ada paket klien yang tertangkap untuk di-replay."
      };
    }

    return {
      ok: true,
      packet: {
        ...lastClient,
        replayed: true
      }
    };
  }

  return {
    setInterceptEnabled,
    isInterceptEnabled,
    hasPendingPacket,
    getPendingPacket,
    getCapturedPackets,
    getLastClientPacket,
    hydratePackets,
    clearPackets,
    sendPacket,
    forwardPendingPacket,
    updateCapturedPacketStatus,
    createReplayPacketSnapshot
  };
}

function waitAsync(delayMs) {
  if (delayMs <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    setTimeout(resolve, delayMs);
  });
}
