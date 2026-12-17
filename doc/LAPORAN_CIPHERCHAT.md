# Laporan Proyek Keamanan Siber: CipherChat

**Judul Aplikasi:** CipherChat — Encrypted Security Helpdesk Bot & Live MITM Sniffer
**Arsitektur:** HTML5 Semantik, Vanilla CSS, dan JavaScript ES6 Modules (Tanpa Build Step)

---

## 1. Pendahuluan & Latar Belakang Pemilihan Aplikasi

Pembelajaran konsep kriptografi klasik seperti Caesar Cipher dan Vigenere Cipher sering kali hanya diimplementasikan sebagai kalkulator enkripsi statis: pengguna memasukkan teks dan kunci, lalu melihat hasil ciphertext di bawahnya. Pendekatan kalkulator semacam itu kurang merepresentasikan risiko nyata pada komunikasi jaringan, seperti bagaimana penyerang memanfaatkan pola angka yang tidak terenkripsi, mengulang paket sah (Replay Attack), atau memodifikasi pesan di tengah perjalanan (Man-in-the-Middle Tampering).

CipherChat dirancang untuk menjawab keterbatasan tersebut dengan membangun simulasi komunikasi dua arah antara **User Client** dan **Security Helpdesk Bot** yang dilewatkan melalui panel pengawasan jaringan (**Live MITM Sniffer & Attack Lab**). Melalui pendekatan ini, perbandingan antara cipher substitusi klasik (mod 26) dan algoritma utama **Dynamic Salted Autokey Substitution (mod 95)** dapat diamati langsung pada skenario lalu lintas data yang realistis, lengkap dengan pengukuran metrik kriptanalisis secara langsung.

Tujuan utama pengembangan proyek ini adalah:
1. Mengimplementasikan 100% mekanisme substitusi modular murni tanpa memanfaatkan pustaka hash atau enkripsi bawaan peramban (`SHA-256`, `MD5`, `HMAC`, maupun `crypto.subtle`).
2. Memperlihatkan secara empiris kelemahan cipher klasik (`Format Leakage`, distribusi frekuensi tidak merata, dan kerentanan terhadap Brute Force 26 shift) dibandingkan substitusi dinamis berbasis *salt* dan status gulir (*rolling autokey*).
3. Menyediakan mekanisme deteksi integritas paket (`INVALID_KEY`, `TAMPERED_PACKET`, dan `REPLAY_ATTACK`) yang deterministik menggunakan pemisahan struktur paket substitusi murni.

---

## 2. Studi Kasus & Ruang Lingkup Implementasi

Studi kasus yang diangkat adalah **Internal Security & Banking Helpdesk Bot** berbasis web mandiri. Dalam skenario ini, pengguna mengirim permintaan layanan sensitif—seperti pengecekan saldo vault, pencarian tiket insiden keamanan, hingga penyimpanan catatan PIN rahasia—kepada Helpdesk Bot melalui kanal jaringan yang dipantau oleh penyerang pasif maupun aktif.

Sistem dibagi menjadi tiga panel kerja paralel dalam satu antarmuka:
1. **Panel 1 (User Client):** Mengatur pemilihan algoritma cipher, input kunci enkripsi klien, validasi batas panjang pesan (maksimal 1.000 karakter), tombol perintah cepat, serta riwayat percakapan hasil dekripsi balasan Bot.
2. **Panel 2 (Live MITM Sniffer & Attack Lab):** Menangkap seluruh ciphertext yang melintas, menyediakan Mode Intercept untuk menahan serta menyunting paksa isi paket, tombol *Replay Packet*, detektor kebocoran format (*Format Leakage*), grafik distribusi frekuensi karakter, penghitung Shannon Entropy & Avalanche Effect, serta simulasi Auto Brute Force 26 shift Caesar.
3. **Panel 3 (Security Bot & Encrypted Storage):** Mengelola kunci dekripsi di sisi penerima secara terpisah dari klien, menampilkan status validasi keamanan (`VERIFIED`, `INVALID_KEY`, `TAMPERED_PACKET`, `REPLAY_ATTACK`), mencatat log audit *Integrity Guard*, dan mengelola penyimpanan ciphertext pada `localStorage` beserta Export/Import JSON.

Seluruh proses berjalan mandiri di sisi klien (*client-side*) tanpa ketergantungan API eksternal maupun server pihak ketiga agar aplikasi dapat dijalankan langsung melalui VS Code Live Server dalam kondisi luring saat demonstrasi akademik, sekaligus tetap siap dipindahkan ke arsitektur backend/WebSocket melalui lapisan adapter.

---

## 3. Alur Logika Sistem & Pemetaan Inti Materi

Alur pengiriman dan penerimaan pesan dua arah pada CipherChat berlangsung dalam lima tahap utama:

1. **Pra-pemrosesan & Enkapsulasi:** Pesan pengguna divalidasi panjang serta format kuncinya. Pada mode utama (`dynamic-sub`), karakter di luar printable ASCII `32–126` (seperti baris baru dan emoji) dikodekan ke representasi ASCII-safe, lalu dibungkus ke objek JSON `{"msg": safeMsg, "ts": epochMs, "tag": "VERIFIED"}`.
2. **Enkripsi Sisi Pengirim (`src/crypto/`):** Plaintext diubah menjadi ciphertext menggunakan mode terpilih (`caesar`, `vigenere`, atau `dynamic-sub`). Di tahap ini konsep substitusi monoalfabetik, polialfabetik, dan substitusi dinamis ASCII-95 diterapkan.
3. **Transmisi & Intersepsi MITM (`src/core/transportAdapter.js`):** Paket terenkripsi melintasi jaringan simulasi. Jika Mode Intercept aktif, *transport adapter* membekukan salinan metadata paket (`packetId`, `algorithm`, `ciphertext`, `timestamp`) secara independen sehingga perubahan pilihan cipher di UI sebelum tombol *Forward* ditekan tidak merusak konteks paket yang tertahan. Di titik ini materi kriptanalisis (kebocoran format, analisis frekuensi, entropi, avalanche, tampering, dan replay) diuji secara langsung.
4. **Dekripsi & Validasi Integritas (`src/security/integrityGuard.js`):** Paket yang tiba di sisi Bot didekripsi menggunakan kunci Bot (`bot-key-input`). Untuk `dynamic-sub`, `IntegrityGuard` memisahkan kesalahan kunci, kerusakan isi paket akibat modifikasi, serta pengulangan paket lama menggunakan struktur data `Set`.
5. **Pemrosesan Bot & Balasan Terenkripsi (`src/core/botEngine.js`):** Jika status verifikasi dinyatakan sah (`VERIFIED`), Bot memproses perintah (`/help`, `/saldo`, `/tiket`, `/simpan`, `/vault`, `/reset`), lalu mengenkripsi teks balasan menggunakan kunci Bot dan mengirimkannya kembali melewati Sniffer menuju User Client untuk didekripsi.

---

## 4. Inti Materi Kriptografi & Modifikasi Algoritma

Seluruh implementasi kriptografi pada CipherChat mematuhi prinsip substitusi modular murni dengan pembantu modulo positif defensif:

```text
safeMod(n, m) = ((n % m) + m) % m
```

### A. Pembanding Klasik: Caesar & Vigenere (`A–Z`, mod 26)
- **Caesar Cipher:** `C_i = (P_i + K) mod 26` dan dekripsi `P_i = safeMod(C_i - K, 26)` dengan syarat `safeMod(K, 26) != 0`.
- **Vigenere Cipher:** `C_i = (P_i + K_{j mod m}) mod 26` dengan kunci minimal 1 huruf alfabet `A–Z`.
- **Perilaku Passthrough:** Karakter selain huruf `A–Z` (angka, spasi, `/`, `#`, tanda titik) dibiarkan lewat apa adanya agar celah **Format Leakage** (misalnya nominal uang atau angka PIN yang tetap terbaca telanjang di Sniffer) terlihat jelas.

### B. Modifikasi Utama: Dynamic Salted Autokey Substitution (mod 95)
Algoritma utama beroperasi pada 95 karakter printable ASCII (`kode 32..126`), dengan pemetaan `idx(ch) = ch.charCodeAt(0) - 32` dan `chr(i) = String.fromCharCode(safeMod(i, 95) + 32)`. Setiap ciphertext disusun dari tiga bagian terpisah (`encSalt + encHeader + encBody`):

1. **Salt Header (`encSalt`, 4 karakter):**
   Dibangkitkan 4 karakter acak `S_0..S_3` dari ruang ASCII-95, lalu dienkripsi terhadap `masterKey` (panjang `L`, minimal 3 karakter printable ASCII):
   ```text
   encSalt[j] = chr((idx(S_j) + idx(masterKey[j % L])) mod 95),   j = 0..3
   ```
   State awal dan kunci efektif dibentuk sebagai:
   ```text
   effectiveKey = masterKey + salt   (panjang m = L + 4)
   R0 = (idx(S_0) + idx(S_1) + idx(S_2) + idx(S_3)) mod 95
   ```

2. **Key-Check Header (`encHeader`, 4 karakter dari `"AUTH"`):**
   Agar perubahan 1 huruf di posisi mana pun pada `masterKey` (termasuk indeks `>= 4` pada kunci panjang) maupun perubahan panjang kunci tetap terdeteksi pada tahap header sebelum membaca body, digunakan fungsi bobot substitusi murni `computeKeyFold`:
   ```text
   keyFold(j)   = (L * (j + 1) + sum_{k=0..L-1}((idx(masterKey[k]) + 1) * (k + j + 1))) mod 95
   encHeader[j] = chr((idx("AUTH"[j]) + idx(effectiveKey[j % m]) + R0 + keyFold(j)) mod 95)
   ```
   Saat dekripsi, jika pemulihan 4 karakter ini tidak menghasilkan string `"AUTH"`, sistem segera menolak paket dengan status **`INVALID_KEY`**.

3. **Encrypted JSON Body (`encBody`, Rolling Autokey):**
   Payload JSON `{"msg": safeMsg, "ts": epochMs, "tag": "VERIFIED"}` dienkripsi karakter demi karakter menggunakan status gulir `R` (diinisialisasi dari `R0`):
   ```text
   Enkripsi:
     C_i    = (P_i + K_i + R) mod 95
     R_next = (3 * R + P_i + i + 1) mod 95

   Dekripsi:
     P_i    = safeMod(C_i - K_i - R, 95)
     R_next = (3 * R + P_i + i + 1) mod 95
   ```
   **Alasan Matematis Pembaruan Koefisien `3 * R`:**
   Pada rancangan awal `R_next = (R + P_i + i + 1) mod 95`, mutasi `delta` pada satu karakter ciphertext `C_i` mengakibatkan `P_i` bergeser `+delta` dan `R_{i+1}` bergeser `+delta`, namun pada indeks berikutnya `P_{i+1}` bergeser `-delta` sehingga `R_{i+2} = (R_{i+1} + delta) + (P_{i+1} - delta) + ...` saling meniadakan (*self-cancellation*) kembali ke nol setelah dua karakter. Kondisi ini berpotensi meloloskan modifikasi digit di tengah timestamp `ts` tanpa merusak `"tag":"VERIFIED"`.
   Dengan mengganti faktor status gulir menjadi `3 * R` (`gcd(3, 95) = 1`), kesalahan merambat sebagai `3*(+delta) + (-delta) = +2*delta`, menghasilkan deret kelipatan `2^k * delta mod 95` di seluruh karakter tersisa. Karena `gcd(2, 95) = 1`, efek berantai tidak pernah padam dan pasti merusak validasi `JSON.parse()` atau `tag !== "VERIFIED"`, sehingga status **`TAMPERED_PACKET`** terpicu secara konsisten.

4. **Proteksi Replay (`Set`):**
   Setelah header `"AUTH"` dan JSON `"VERIFIED"` lolos, `IntegrityGuard` memeriksa keberadaan `replayToken = salt + ":" + ts` di dalam `Set`. Jika token sudah pernah tercatat, paket ditolak dengan status **`REPLAY_ATTACK`**.

---

## 5. Karakteristik Sistem sebagai Aplikasi Fungsional Utuh

CipherChat memenuhi kriteria aplikasi fungsional penuh dan bukan sekadar alat konversi teks satu arah karena memiliki komponen operasional berikut:

1. **Pemrosesan Perintah Berstatus (*Stateful Bot Engine*):** Helpdesk Bot mengelola state internal nyata (`balance`, daftar `tickets`, dan array `vault`) yang berubah sesuai urutan perintah pengguna (`/simpan` menambah isi vault, `/vault` membaca isi terbaru, `/tiket #402` mencari tiket spesifik, dan `/reset` mengembalikan state awal).
2. **Manajemen Kunci Terpisah Dua Pihak:** Kunci enkripsi klien (`client-key-input`) dan kunci dekripsi Bot (`bot-key-input`) berdiri independen sehingga skenario ketidakcocokan kunci (`INVALID_KEY`) maupun sinkronisasi kunci (`btn-sync-keys`) dapat disimulasikan secara nyata.
3. **Persistensi Data Terenkripsi & Pemulihan Defensif:** Riwayat paket disimpan dalam bentuk envelope ciphertext pada `localStorage` tanpa pernah menyimpan plaintext ataupun kunci. Aplikasi juga mendukung Export/Import berkas JSON serta pemulihan aman menggunakan blok `try-catch` apabila data penyimpanan atau berkas impor rusak.
4. **Telemetri Kriptanalisis Real-Time:** Seluruh metrik evaluasi (distribusi frekuensi per mode cipher, Shannon Entropy dalam bit/karakter, Avalanche Effect antar-pesan klien berurutan, durasi Brute Force dalam milidetik, dan peringatan *Format Leakage*) dihitung secara langsung dari lalu lintas payload yang tertangkap di Sniffer.

---

## 6. Blueprint Arsitektur, Manajemen Folder & Clean Code

### A. Struktur Direktori Proyek
```text
Projek-Keamanan-Syber/
├── index.html
├── README.md
├── doc/
│   ├── HANDOFF_UI.md
│   └── LAPORAN_CIPHERCHAT.md
├── assets/
│   └── styles/
│       └── main.css
└── src/
    ├── main.js
    ├── crypto/
    │   ├── charset.js
    │   ├── caesar.js
    │   ├── vigenere.js
    │   ├── dynamicSub.js
    │   └── cipherFactory.js
    ├── security/
    │   ├── frequencyAnalyzer.js
    │   ├── bruteForceSim.js
    │   └── integrityGuard.js
    ├── core/
    │   ├── botEngine.js
    │   ├── transportAdapter.js
    │   └── storageAdapter.js
    └── ui/
        ├── domContract.js
        └── renderer.js
```

### B. Prinsip Clean Code & Skalabilitas
1. **Isolasi Zero-DOM:** Seluruh berkas di dalam `src/crypto/` dan `src/security/` terverifikasi bebas dari `document`, `window`, dan `localStorage`, sehingga dapat langsung dipindahkan ke server Node.js/REST API tanpa modifikasi logika.
2. **Kontrak `data-js` Anti-Bentrok:** Seluruh 33 elemen antarmuka diambil terpusat melalui `src/ui/domContract.js` menggunakan atribut `[data-js="..."]`, memisahkan pengikatan logika JavaScript dari class CSS agar tim UI leluasa menata ulang tampilan.
3. **Pencegahan XSS Mutlak:** Seluruh konten dinamis pada `src/ui/renderer.js` dirender via `textContent` dan `replaceChildren()`, tanpa penggunaan `innerHTML`.
4. **Kesiapan Skalabilitas Transport:** Operasi pengiriman dan penerimaan pesan melewati fungsi asinkron `sendPacket` pada `src/core/transportAdapter.js`, sehingga penggantian jalur simulasi menjadi WebSocket atau `fetch` REST API cukup dilakukan pada modul adapter tersebut.

---

## 7. Matriks Pengujian Valid Sistem (SYS-01 s.d. SYS-10) & Pengujian Serangan Kriptanalisis (SEC-01 s.d. SEC-06)

Pengujian dijalankan pada dua lapis: verifikasi modul ES6 di Node.js (`v26.13.1`) dan pengujian langsung antarmuka di Google Chrome melalui Chrome DevTools (`0` error console, `0` warning, `32/32` respons HTTP `200` setelah pemuatan ulang tanpa cache).

| ID Uji | Skenario Pengujian | Hasil Aktual Terverifikasi | Status |
| :--- | :--- | :--- | :--- |
| SYS-01 | Enkripsi & dekripsi round-trip string campuran (`/simpan Pin #99 & Rp1.500.000 (OK!)`) pada `dynamic-sub` | Plaintext hasil dekripsi Bot dan pembacaan ulang `/vault` di Chrome serta Node.js identik 100%. | Lulus |
| SYS-02 | Penolakan input pesan kosong atau kunci kosong/tidak valid | Pengiriman kosong di Chrome ditolak halus melalui `client-key-validation` (`"Pesan tidak boleh kosong."`) tanpa dialog alert atau error console. | Lulus |
| SYS-03 | Dukungan karakter Unicode, emoji, dan baris baru (`Halo 🔒🚀\nbaris2`) serta literal `%` | `Shift+Enter` membentuk baris baru (`16 / 1000 karakter`); enkripsi dan dekripsi kembali lossless di Chrome maupun Node.js. | Lulus |
| SYS-04 | Pengujian seluruh perintah Bot (`/help`, `/saldo`, `/tiket`, `/simpan`, `/vault`, `/reset`) dan pesan tak dikenal | Seluruh perintah mengembalikan balasan terenkripsi melewati Sniffer dan terdekripsi rapi di riwayat chat Chrome. | Lulus |
| SYS-05 | Persistensi ciphertext saat refresh (`F5`), inspeksi storage, serta Export/Import JSON | Setelah refresh di Chrome, 29 paket terenkripsi (`PKT-0001` s.d. `PKT-0029`) tetap dimuat dan tampil di Sniffer log; fungsi Export/Import JSON tervalidasi di `storageAdapter.js` via Node.js. | Lulus |
| SYS-06 | Validasi kunci per mode (`caesar` bukan kelipatan 26, `vigenere` min. 1 huruf A–Z, `dynamic-sub` min. 3 kar) | Input kunci `26` pada Caesar di Chrome langsung ditolak dengan pesan `"Geseran kelipatan 26 (mod 26 === 0) menghasilkan teks identitas tanpa enkripsi."`; seluruh mode teruji di Node.js. | Lulus |
| SYS-07 | Pengujian Anti-XSS (`<script>alert('XSS')</script>`) | Di Chrome DevTools, tidak ada dialog JS yang berjalan; tag script tampil sebagai teks mentah di `chat-history` lewat `textContent`. | Lulus |
| SYS-08 | Konsistensi snapshot metadata saat Mode Intercept (`cipher-select` diubah sebelum Forward) | Paket `PKT-0015 (dynamic-sub)` tetap diproses sebagai `dynamic-sub` oleh Bot meskipun dropdown UI diganti ke `caesar` sebelum Forward. | Lulus |
| SYS-09 | Uji batas input 1.000 karakter dan ketahanan tata letak 3 kolom | Pengiriman 1.000 karakter `'A'` di Chrome menampilkan hitungan `1000 / 1000 karakter`, grid 3 kolom (`458.66px` per panel pada lebar `1440px`) tetap sejajar, dan `overflow-wrap: anywhere` mencegah horizontal overflow. | Lulus |
| SYS-10 | Pemulihan *Corrupted Storage* dan penolakan *Import JSON* rusak | JSON rusak di `localStorage` otomatis dipulihkan ke array kosong (`recoveredFromCorruption: true`) dan file impor tidak valid ditolak aman melalui `try-catch` di `storageAdapter.js`. | Lulus |
| SEC-01 | Simulasi Auto Brute Force 26 shift pada Caesar Cipher | Di Chrome DevTools, 26 kemungkinan shift selesai dalam `0.40 ms` (`0.220 ms` di Node.js) dengan kandidat terbaik `Shift +3` tersorot otomatis. | Lulus |
| SEC-02 | Agregasi 5x sampel trafik membandingkan kebocoran format, grafik frekuensi, dan Shannon Entropy | Di Chrome setelah isolasi per mode: `caesar` memicu alert *Format Leakage* (`8821`, `500.000`, `4490`, `1.250.000`), entropi `5.091 bit/karakter` (53 simbol unik, puncak `[spasi]` 11,3%); `dynamic-sub` mencapai entropi `6.498 bit/karakter` (95 simbol unik, puncak tertinggi hanya 2,0%). | Lulus |
| SEC-03 | Modifikasi 1 karakter pada `encBody` (indeks >= 8) saat Intercept di `dynamic-sub` | Tombol `btn-tamper-hint` mengubah indeks `34` (`'t' -> 'u'`) di Chrome dan langsung memicu `TAMPERED_PACKET` saat Forward; uji menyeluruh pada seluruh 52 indeks `encBody` di Node.js 100% memicu `TAMPERED_PACKET`. | Lulus |
| SEC-04 | Pengubahan 1 huruf terakhir pada `Bot Decryption Key` (`CIPHER-KEY-2026` -> `CIPHER-KEY-2027`) | Di Chrome dan Node.js, header `"AUTH"` gagal divalidasi akibat `computeKeyFold` dan langsung menampilkan `INVALID_KEY` tanpa error console. | Lulus |
| SEC-05 | Pengiriman ulang paket sah `dynamic-sub` lewat tombol `Replay Packet` | `IntegrityGuard` mendeteksi duplikasi token `salt:ts` di dalam `Set` dan memblokir paket dengan badge `REPLAY_ATTACK`. | Lulus |
| SEC-06 | Pengiriman 2 pesan identik pada `dynamic-sub` untuk mengukur Avalanche Effect | Di Chrome DevTools tercatat perubahan karakter sebesar `96.3% (79/82 kar)` dan `100.0% (81/81 kar)` (melebihi ambang >85%). | Lulus |

---

## 8. Kesimpulan & Tujuan yang Tercapai

Proyek CipherChat berhasil diimplementasikan secara lengkap sesuai rancangan arsitektur modular dengan pemisahan murni antara logika kriptografi, analisis keamanan, adapter sistem, dan lapisan antarmuka pengguna. Seluruh skenario fungsional (`SYS-01` s.d. `SYS-10`) serta skenario serangan kriptanalisis (`SEC-01` s.d. `SEC-06`) telah lulus verifikasi baik pada tingkat modul ES6 maupun eksekusi antarmuka langsung di Google Chrome dengan nol error pada Console.

Pencapaian teknis utama mencakup:
1. Pembuktian kelemahan cipher substitusi klasik (mod 26) terhadap inspeksi pola non-huruf, analisis frekuensi, serta serangan brute force di bawah 1 milidetik.
2. Perancangan protokol substitusi murni 3 bagian (`encSalt` + `encHeader "AUTH"` + `encBody`) dengan penguatan `computeKeyFold` dan koefisien gulir `3 * R` untuk membedakan secara tegas antara kegagalan kunci, modifikasi paket, dan serangan replay tanpa menggunakan fungsi hash kriptografis.
3. Kesiapan penuh pemeliharaan bersama tim antarmuka melalui kontrak 33 atribut `data-js` dan dokumentasi serah-terima terstandar.

Pengembangan lanjutan yang terbuka dari arsitektur ini adalah mengganti fungsi `sendPacket` pada `src/core/transportAdapter.js` dengan koneksi WebSocket dua arah serta memindahkan `src/crypto/` dan `src/security/` ke lingkungan Node.js sebagai layanan validasi sisi server.

---

## 9. Log Pembaruan & Status Revisi UI

### Status Revisi Saat Ini
- **Lapisan Logika, Keamanan, Core, & Kontrak DOM:** Selesai dan terverifikasi (`v1.0`).
- **Lapisan Antarmuka (`index.html` & `assets/styles/main.css`):** Integrasi desain UI penuh (*full-viewport dashboard*, panduan alur 3 tahap, dan akordion lab) serta perbaikan scroll Flexbox telah terverifikasi pada Chrome DevTools dengan `0` error dan `0` warning (`v1.2`).

### Log Pembaruan
| Tanggal | Versi | Ringkasan Perubahan | Pelaksana |
| :--- | :--- | :--- | :--- |
| 2026-12-17 | v1.0 | Implementasi awal seluruh modul `src/`, kontrak 33 `data-js`, perbaikan koefisien `3 * rollingState`, isolasi analitik per mode, dan verifikasi Chrome DevTools. | Tim Logika & Arsitektur |
| 2026-12-17 | v1.1 | Desain ulang UI *full-viewport* pada `index.html` dan `assets/styles/main.css` (panduan alur kerja, ikon SVG, komponen switch, dan panel akordion lab) dengan 33/33 kontrak `data-js` utuh (`commit 0570bcb`). | Anggota Tim Full UI (`janathazhafran`) |
| 2026-12-17 | v1.2 | Perbaikan bug penyusutan Flexbox pada `.panel__body > *` dan `.lab-accordion` (`flex-shrink: 0`) agar seluruh akordion lab serta tombol Brute Force & Storage dapat digulir dan diklik penuh pada layar laptop `1440x668` (`0` console error/warning pada verifikasi ulang Chrome DevTools). | Tim Logika & Integrasi |
