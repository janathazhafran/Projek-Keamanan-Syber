# Panduan Handoff Tim Full UI — CipherChat

Dokumen ini menjadi arsip resmi panduan serah-terima pekerjaan dari tim logika dan arsitektur kepada anggota tim **Full UI** (Orang 3).

## 1. Status Bagian Logika & Arsitektur (Sudah Berjalan 100%)

Seluruh modul di bawah folder `src/` sudah selesai, teruji pada Node.js maupun Google Chrome (0 error dan 0 warning pada Chrome DevTools), serta siap langsung dipakai:

- Mesin kriptografi murni (`src/crypto/`): Caesar (mod 26), Vigenere (mod 26), Dynamic Salted Autokey Substitution (mod 95) dengan header `encSalt` + `encHeader ("AUTH")` + `encBody`, `computeKeyFold`, serta encoding ASCII-safe lossless untuk newline dan emoji.
- Mesin kriptanalisis & pertahanan (`src/security/`): analisis frekuensi karakter, Shannon Entropy, persentase Avalanche per mode cipher, deteksi Format Leakage, Auto Brute Force 26 shift Caesar (< 1 ms), serta Integrity Guard (`VERIFIED`, `INVALID_KEY`, `TAMPERED_PACKET`, `REPLAY_ATTACK`).
- Mesin bot, jaringan simulasi, dan penyimpanan (`src/core/`): perintah Helpdesk Bot (`/help`, `/saldo`, `/tiket`, `/simpan`, `/vault`, `/reset`), Mode Intercept + snapshot independen + Replay, serta `localStorage` + Export/Import JSON.
- Kontrak DOM (`src/ui/domContract.js`) dan renderer aman berbasis `textContent` (`src/ui/renderer.js`).

## 2. Batas Wilayah File yang Boleh Diubah

Anggota tim Full UI hanya diperbolehkan menyunting dua file berikut:

1. `assets/styles/main.css` — bebas mendesain ulang warna, tipografi, grid, jarak antar-elemen, responsivitas, animasi transisi ringan, dan tampilan bar grafik frekuensi serta badge status.
2. `index.html` — boleh menata ulang pembungkus layout (`div`, `section`, `header`, ikon SVG, atau class CSS) agar tampilan lebih rapi, selama **33 atribut `data-js="..."`** dan `<script type="module" src="./src/main.js"></script>` tetap utuh.

## 3. Daftar 33 Atribut `data-js` Wajib Tetap Ada di `index.html`

- **Panel 1 (User Client):** `cipher-select`, `client-key-input`, `client-key-validation`, `chat-input`, `char-counter`, `btn-send`, `btn-sample-5x`, `quick-cmd-container` (beserta tombol `data-command="..."` di dalamnya), `chat-history`.
- **Panel 2 (Live MITM Sniffer & Attack Lab):** `intercept-toggle`, `sniffer-status`, `sniffer-payload-input`, `btn-tamper-hint`, `btn-forward-packet`, `btn-replay-packet`, `sniffer-leak-alert`, `sniffer-log`, `btn-run-freq`, `freq-chart-container`, `entropy-value`, `avalanche-value`, `btn-run-bruteforce`, `bruteforce-output`.
- **Panel 3 (Security Bot & Encrypted Storage):** `bot-key-input`, `btn-sync-keys`, `bot-security-badge`, `bot-log`, `btn-inspect-storage`, `storage-preview`, `btn-export-json`, `btn-import-json`, `import-file-input`, `btn-clear-storage`.

Catatan penting untuk CSS:
- Pertahankan properti `overflow-wrap: anywhere;` dan `word-break: break-word;` pada kontainer ciphertext, chat, log sniffer, dan preview storage agar pesan panjang hingga 1.000 karakter tidak merusak tata letak 3 kolom.
- Class status yang dihasilkan dinamis oleh `src/ui/renderer.js` dan perlu dipertahankan styling-nya di `assets/styles/main.css`: `.chat-entry`, `.sniffer-item`, `.freq-row`, `.freq-row__bar`, `.bf-row`, `.bf-row--recommended`, `.bot-log-item`, `.status-pill--verified`, `.status-pill--invalid-key`, `.status-pill--tampered-packet`, `.status-pill--replay-attack`, `.security-badge--verified`, `.security-badge--invalid-key`, `.security-badge--tampered-packet`, `.security-badge--replay-attack`, `.leak-alert--safe`, dan `.leak-alert--danger`.

## 4. Aturan Wajib (Prompt Guardrail) untuk AI Asisten Tim UI

Salin dan tempel blok aturan berikut setiap kali meminta bantuan AI untuk memoles UI:

```text
ATURAN KERAS PENGERJAAN UI CIPHERCHAT (WAJIB DIPATUHI):
1. DILARANG KERAS menyentuh, mengedit, atau membuat ulang file apa pun di dalam folder `src/`. Seluruh logika kriptografi, keamanan, Helpdesk Bot, dan DOM binding sudah final dan teruji.
2. Kamu HANYA boleh mengedit `assets/styles/main.css` dan penataan visual/class HTML di `index.html`.
3. DILARANG menghapus, mengubah nama, atau menduplikasi satu pun dari 33 atribut `data-js="..."` beserta atribut `data-command="..."` pada tombol perintah cepat di `index.html`, serta wajib menjaga `<script type="module" src="./src/main.js"></script>`.
4. DILARANG menambahkan inline script (`<script>`), event handler HTML (`onclick="..."`), atau penggunaan `innerHTML` di mana pun.
5. Pertahankan `overflow-wrap: anywhere` pada area tampilan ciphertext, log sniffer, dan chat agar teks panjang (1.000 karakter) tidak menyebabkan horizontal overflow.
6. Hindari teks pemasaran berlebihan/klise; pertahankan istilah kriptografi yang akurat secara akademis.
```
