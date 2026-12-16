/**
 * @fileoverview Mesin pemroses perintah Security Helpdesk Bot beserta state dummy
 * (saldo akun, tiket layanan, dan brankas catatan/vault).
 */

const INITIAL_BALANCE = 2500000;

function createInitialState() {
  return {
    balance: INITIAL_BALANCE,
    tickets: [
      { id: "#402", title: "Audit Kebocoran Kredensial API", status: "OPEN" },
      { id: "#401", title: "Rotasi Kunci Terminal Helpdesk", status: "CLOSED" }
    ],
    vault: ["PIN-DEFAULT-1024 (Aktif)"]
  };
}

function formatRupiah(amount) {
  return `Rp${Number(amount).toLocaleString("id-ID")}`;
}

/**
 * Membuat instance Helpdesk Bot Engine dengan state terisolasi.
 *
 * @returns {{
 *   processCommand: (rawMessage: string) => { command: string, reply: string },
 *   getStateSnapshot: () => object,
 *   resetState: () => void
 * }} Instance Bot Engine.
 */
export function createBotEngine() {
  let state = createInitialState();

  function resetState() {
    state = createInitialState();
  }

  function getStateSnapshot() {
    return {
      balance: state.balance,
      tickets: state.tickets.map((ticket) => ({ ...ticket })),
      vault: [...state.vault]
    };
  }

  /**
   * Memproses perintah atau pesan teks terdekripsi yang diterima Bot.
   *
   * @param {string} rawMessage Plaintext terdekripsi dari klien.
   * @returns {{ command: string, reply: string }} Nama perintah terdeteksi & teks balasan Bot.
   */
  function processCommand(rawMessage) {
    const message = String(rawMessage ?? "").trim();
    if (message.length === 0) {
      return {
        command: "EMPTY",
        reply: "Perintah kosong diterima. Ketik /help untuk melihat daftar layanan."
      };
    }

    const [rawCmd, ...argTokens] = message.split(/\s+/);
    const command = rawCmd.toLowerCase();
    const argumentText = message.slice(rawCmd.length).trim();

    switch (command) {
      case "/help":
        return {
          command: "/help",
          reply: [
            "Layanan Security Helpdesk Bot:",
            "- /saldo : Cek saldo vault akun",
            "- /tiket [#id] : Cek status tiket insiden (contoh: /tiket #402)",
            "- /simpan <catatan> : Simpan data sensitif ke vault",
            "- /vault : Tampilkan isi vault terenkripsi",
            "- /reset : Pulihkan data sesi Helpdesk ke kondisi awal"
          ].join("\n")
        };

      case "/saldo":
        return {
          command: "/saldo",
          reply: `Saldo Vault Keamanan: ${formatRupiah(state.balance)} | Status Akun: AKTIF | Item Vault: ${state.vault.length}`
        };

      case "/tiket":
        return handleTicketCommand(argTokens[0]);

      case "/simpan":
        return handleSaveCommand(argumentText);

      case "/vault":
        return handleVaultCommand();

      case "/reset":
        resetState();
        return {
          command: "/reset",
          reply: `State Helpdesk Bot dipulihkan. Saldo awal: ${formatRupiah(state.balance)}, Tiket aktif: ${state.tickets[0].id}.`
        };

      default:
        return {
          command: "UNKNOWN",
          reply: `Pesan diterima (${message.length} karakter): "${truncateForEcho(message, 80)}". Gunakan /help untuk perintah resmi.`
        };
    }
  }

  function handleTicketCommand(requestedId) {
    if (!requestedId) {
      const summary = state.tickets
        .map((ticket) => `${ticket.id} [${ticket.status}] ${ticket.title}`)
        .join(" | ");
      return {
        command: "/tiket",
        reply: `Daftar Tiket Keamanan: ${summary}`
      };
    }

    const normalizedId = requestedId.startsWith("#") ? requestedId : `#${requestedId}`;
    const found = state.tickets.find(
      (ticket) => ticket.id.toLowerCase() === normalizedId.toLowerCase()
    );

    if (!found) {
      return {
        command: "/tiket",
        reply: `Tiket ${normalizedId} tidak ditemukan. Gunakan /tiket untuk daftar tiket tersedia.`
      };
    }

    return {
      command: "/tiket",
      reply: `Tiket ${found.id} | Status: ${found.status} | Perihal: ${found.title}`
    };
  }

  function handleSaveCommand(entry) {
    if (!entry) {
      return {
        command: "/simpan",
        reply: "Format tidak lengkap. Contoh penggunaan: /simpan PIN-8821 Rp500.000"
      };
    }

    state.vault.push(entry);
    return {
      command: "/simpan",
      reply: `Entri #${state.vault.length} disimpan ke Vault: "${entry}"`
    };
  }

  function handleVaultCommand() {
    if (state.vault.length === 0) {
      return {
        command: "/vault",
        reply: "Vault saat ini kosong."
      };
    }

    const lines = state.vault.map((entry, idx) => `${idx + 1}. ${entry}`);
    return {
      command: "/vault",
      reply: `Isi Vault (${state.vault.length} entri):\n${lines.join("\n")}`
    };
  }

  return {
    processCommand,
    getStateSnapshot,
    resetState
  };
}

function truncateForEcho(text, maxLength) {
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength)}...`;
}
