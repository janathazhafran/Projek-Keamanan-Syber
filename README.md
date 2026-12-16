# CipherChat — Encrypted Security Helpdesk Bot & Live MITM Sniffer

Aplikasi web simulasi komunikasi terenkripsi antara **User Client** dan **Security Helpdesk Bot** yang dilengkapi **Live MITM Sniffer & Attack Lab**. Dibangun dengan HTML5 semantik, Vanilla CSS, dan ES6 Modules tanpa proses *build*, tanpa ketergantungan framework/CDN eksternal, dan 100% algoritma substitusi modular murni (tanpa SHA-256, MD5, HMAC, maupun `crypto.subtle`).

---

## 1. Struktur Arsitektur & Pemisahan Lapisan

```text
Projek-Keamanan-Syber/
├── index.html                        # Kerangka HTML5 berkontrak data-js="..."
├── README.md                         # Dokumentasi arsitektur, rumus, panduan demo & tim
├── assets/
│   └── styles/
│       └── main.css                  # Kerangka styling responsif 3 panel (area kerja UI)
└── src/
    ├── main.js                       # Entry point & koordinasi event aplikasi
    ├── crypto/                       # PURE FUNCTIONS (0% DOM/window/localStorage)
    │   ├── charset.js                # Tabel 95 printable ASCII (32–126) & ASCII-safe lossless
    │   ├── caesar.js                 # Pembanding 1: Caesar Cipher klasik (A-Z, mod 26)
    │   ├── vigenere.js               # Pembanding 2: Vigenere Cipher standar (A-Z, mod 26)
    │   ├── dynamicSub.js             # Algoritma Utama: Dynamic Salted Autokey (mod 95)
    │   └── cipherFactory.js          # Router mode cipher, validasi kunci & envelope JSON
    ├── security/                     # PURE LOGIC KRIPTANALISIS & SERANGAN (0% DOM)
    │   ├── frequencyAnalyzer.js      # Distribusi frekuensi, Shannon Entropy, Avalanche & Leak
    │   ├── bruteForceSim.js          # Simulasi brute force 26 shift Caesar + durasi ms
    │   └── integrityGuard.js         # Deteksi INVALID_KEY, TAMPERED_PACKET & REPLAY_ATTACK
    ├── core/                         # ADAPTER LOGIKA BISNIS, TRANSPORT & STORAGE
    │   ├── botEngine.js              # Pemroses perintah Helpdesk (/help, /saldo, /tiket, dll.)
    │   ├── transportAdapter.js       # Simulasi kanal jaringan, Intercept snapshot & Replay
    │   └── storageAdapter.js         # Simpan/muat ciphertext localStorage + Export/Import JSON
    └── ui/                           # LAPISAN DOM & ANTI-XSS
        ├── domContract.js            # Kontrak terpusat 33 atribut data-js="..."
        └── renderer.js               # Render chat, sniffer, chart & alert via textContent
```

---

## 2. Spesifikasi Matematis Kriptografi

### A. Ruang Karakter & Modulo Aman (`src/crypto/charset.js`)
- Printable ASCII: kode `32..126` ($N = 95$), dengan:
  $$\text{idx}(ch) = \text{charCodeAt}(0) - 32, \qquad \text{chr}(i) = \text{String.fromCharCode}(\text{safeMod}(i, 95) + 32)$$
- Modulo positif defensif:
  $$\text{safeMod}(n, m) = ((n \bmod m) + m) \bmod m$$
- Karakter di luar rentang `32..126` (seperti `\n` dan emoji) di-*encode* menjadi UTF-8 percent-escape (`%XX`) secara *lossless* sebelum enkripsi dan dipulihkan kembali setelah dekripsi.

### B. Pembanding Klasik (`caesar.js` & `vigenere.js`)
- **Caesar (`mod 26`):** $C_i = (P_i + K) \bmod 26$, $P_i = \text{safeMod}(C_i - K, 26)$.
- **Vigenère (`mod 26`):** $C_i = (P_i + K_{j \bmod m}) \bmod 26$, $P_i = \text{safeMod}(C_i - K_{j \bmod m}, 26)$.
- Karakter non-alfabet (angka, spasi, `/`, `#`, simbol mata uang) dilewatkan *passthrough* agar celah **Format Leakage** teramati kontras di Panel Sniffer.

### C. Algoritma Utama: Dynamic Salted Autokey Substitution (`dynamicSub.js`)
Setiap ciphertext tersusun dari 3 bagian terangkai (`encSalt + encHeader + encBody`):
1. **Salt Header (4 karakter):** Acak $S_0..S_3 \in [0..94]$, dienkripsi dengan `masterKey`:
   $$\text{encSalt}[j] = \text{chr}((\text{idx}(S_j) + \text{idx}(\text{masterKey}[j \bmod L])) \bmod 95), \quad j \in \{0..3\}$$
2. **State Awal & Effective Key:**
   $$\text{effectiveKey} = \text{masterKey} \mathbin{\Vert} \text{salt} \quad (\text{panjang } m = L + 4), \qquad R_0 = \left(\sum_{j=0}^{3} \text{idx}(S_j)\right) \bmod 95$$
3. **Key-Check Header (4 karakter dari `"AUTH"`):** Menggunakan bobot posisi seluruh `masterKey`:
   $$\text{keyFold}(j) = \left(L \cdot (j + 1) + \sum_{k=0}^{L-1} (\text{idx}(\text{masterKey}[k]) + 1)(k + j + 1)\right) \bmod 95$$
   $$\text{encHeader}[j] = \text{chr}((\text{idx}(\text{"AUTH"}[j]) + \text{idx}(\text{effectiveKey}[j \bmod m]) + R_0 + \text{keyFold}(j)) \bmod 95)$$
4. **Encrypted JSON Body (Rolling Autokey):** Plaintext dibungkus sebagai `{"msg": safeMsg, "ts": epochMs, "tag": "VERIFIED"}`:
   $$C_i = (P_i + K_i + R) \bmod 95, \qquad R_{\text{next}} = (3R + P_i + i + 1) \bmod 95$$
   Dekripsi body:
   $$P_i = \text{safeMod}(C_i - K_i - R, 95), \qquad R_{\text{next}} = (3R + P_i + i + 1) \bmod 95$$
   *(Koefisien $3R$ mencegah self-cancellation diferensial $+\delta / -\delta$ yang terjadi bila memakai koefisien $1R$, sehingga gangguan 1 karakter di tengah `encBody` merambat sebagai kelipatan $2^k \bmod 95$ dan pasti merusak JSON/`"VERIFIED"`.)*

### D. Pembedaan Status Integritas (`integrityGuard.js`)
- **`INVALID_KEY`:** Dekripsi `encHeader` tidak menghasilkan `"AUTH"`.
- **`TAMPERED_PACKET`:** Header `"AUTH"` cocok (kunci valid), tetapi dekripsi `encBody` gagal `JSON.parse()` atau `tag !== "VERIFIED"` akibat efek gulir berantai $R$.
- **`REPLAY_ATTACK`:** Header & body valid, namun token sesi `salt + ":" + ts` sudah tercatat di dalam `Set` pada `IntegrityGuard`.

---

## 3. Cara Menjalankan & Panduan Demo Dosen

1. Buka folder proyek di **VS Code**.
2. Jalankan **`index.html`** via ekstensi **Live Server** (atau server statis apa saja karena ES6 Modules membutuhkan HTTP origin, bukan `file://`).
3. **Skenario Demo Cepat:**
   - **Kelemahan Caesar & Format Leakage (`SEC-01`, `SEC-02`):** Pilih `Caesar Cipher`, klik **Kirim 5x Sampel Trafik** -> lihat angka PIN/saldo bocor di `sniffer-leak-alert`, grafik frekuensi menumpuk, lalu klik **Jalankan Brute Force** (26 shift terbongkar dalam < 5 ms).
   - **Kekuatan `dynamic-sub` (`SYS-01`, `SYS-03`, `SEC-06`):** Pilih `Dynamic Salted Autokey`, kirim pesan campuran/emoji/baris baru atau kirim pesan identik dua kali -> amati **Avalanche Effect** > 85% dan entropi meningkat tanpa kebocoran format.
   - **Tampering (`SEC-03`):** Aktifkan **Mode Intercept**, kirim pesan di `dynamic-sub`, klik **Ubah 1 Karakter Body (Tamper Hint)**, lalu klik **Forward Packet** -> Bot memicu **`TAMPERED_PACKET`**.
   - **Invalid Key (`SEC-04`):** Ubah 1 huruf pada **Bot Decryption Key**, kirim pesan -> Bot memicu **`INVALID_KEY`**.
   - **Replay Attack (`SEC-05`):** Klik **Samakan Kunci**, kirim 1 pesan sah di `dynamic-sub`, lalu klik **Replay Packet** -> Bot memicu **`REPLAY_ATTACK`**.
   - **Persistensi & Recovery (`SYS-05`, `SYS-10`):** Tekan `F5` untuk membuktikan riwayat ciphertext tetap dimuat dari `localStorage`; uji Export & Import JSON.

---

## 4. Pembagian Peran Tim (3 Orang)

| Peran | Fokus Modul | Tanggung Jawab |
| :--- | :--- | :--- |
| **Anggota 1 — Crypto & Security Logic** | `src/crypto/*`, `src/security/*` | Rumus substitusi mod 26/mod 95, ASCII-safe encoding, Shannon Entropy, Avalanche %, Brute Force, dan Integrity Guard. |
| **Anggota 2 — Core Engine & Integrasi** | `src/core/*`, `src/main.js`, `src/ui/domContract.js` | State Helpdesk Bot, Transport MITM snapshot, penyimpanan `localStorage`/JSON, dan pengikatan event `data-js`. |
| **Anggota 3 — Full UI & Renderer Polish** | `index.html`, `assets/styles/main.css`, `src/ui/renderer.js` | Tata letak 3 panel responsif, tipografi, animasi/warna badge keamanan, dan keutuhan seluruh 33 atribut `data-js` + `textContent`. |
