# Notes Ringkas Presentasi, Cara Run & Antisipasi Tanya Jawab Dosen — VeriSeal

---

## 1. Cara Menjalankan Aplikasi Tanpa VS Code Live Server

ES6 Modules (`<script type="module" src="./src/main.js">`) membutuhkan protokol `http://` (bukan `file://` dari klik ganda Finder). Jika ekstensi **Live Server** di VS Code bermasalah/tidak bisa dijalankan, gunakan salah satu dari 3 cara berikut dari terminal di dalam folder proyek:

1. **Python HTTP Server (Paling Cepat, sudah bawaan Mac):**
   ```bash
   python3 -m http.server 5500 --bind 127.0.0.1
   ```
   Lalu buka browser dan ketik: `http://127.0.0.1:5500/`
   *(Jika port `5500` bentrok/terpakai, ganti saja angkanya misal `5501` atau `8080`.)*

2. **Node.js Static Server (jika Node terpasang):**
   ```bash
   npx --yes serve -l 5500 .
   ```
   Lalu buka `http://localhost:5500/`

3. **VS Code Live Preview (ekstensi resmi Microsoft):**
   Buka Command Palette (`Cmd+Shift+P`), ketik `Live Preview: Show Preview (External Browser)` pada `index.html`.

---

## 2. Pembagian Peran Presentasi (1 Demo UI + 2 Jelaskan Kode)

### Orang 1 — Eksekutor Live Demo & Alur Tampilan (`index.html`, `assets/styles/main.css`)
- **Tugas:** Mengoperasikan browser, menunjukkan *Role-Based Flow* (`Login` -> `Admin 3 Tab` -> `Pembeli`), sambil menjelaskan apa yang terlihat di layar.
- **Urutan Klik Cepat:**
  1. Login **Admin** (`Isi Akun Admin` -> `Masuk ke Sistem`).
  2. Buka Tab 2 **Katalog & Status Klaim**: tunjukkan 3 barang *pre-seed* (Jordan belum diklaim, Hermes sudah diklaim, Rolex revoked), coba ketik `AJ1-SEED` di kolom cari & filter `Tas`. Salin kode **Air Jordan 1** dan **Rolex**.
  3. Buka Tab 1 **Tambah Produk**: klik preset `Hermes Birkin 25`, klik **Generate Kode Produk** (tunjukkan kode `DYN::` padat tanpa spasi) dan **Generate 5x Batch** (tunjukkan **Avalanche >85%**).
  4. Buka Tab 3 **Audit Keamanan Cipher (Internal QA)**: tunjukkan entropi tinggi `DYN::` (`~6.4–6.5`), klik **Uji Mutasi Delta 47** -> **Uji ke Mesin Verifikasi** -> **`TAMPERED_CODE`**. Lalu ganti mode Tab 1 ke `Caesar`, klik **Generate 5x Batch**, kembali ke Tab 3 -> tunjukkan *Format Leakage* merah + **Jalankan Brute Force** (`< 2 ms`, `Shift +3`). *(Kembalikan Tab 1 ke `Dynamic Salted Autokey` sebelum logout.)*
  5. Logout -> Login **Pembeli** (`Isi Akun Pembeli` -> `Masuk ke Sistem`):
     - Tempel kode **Air Jordan 1** + spasi awal/akhir -> **`AUTHENTIC`**, klik **Cetak / Simpan PDF Sertifikat**, tunjukkan masuk ke **Koleksi Barang Asli Saya**.
     - Klik **Verifikasi Keaslian** sekali lagi pada kode sama -> **`CLONED_CODE`**.
     - Tempel kode **Rolex** -> **`REVOKED_CODE`**, isi form **Laporkan Penjual** (mis. `Toko Palsu Demo`) -> kirim.
     - Kembali ke **Admin -> Tab 2** -> tunjukkan Log Insiden bertambah & laporan toko muncul.

### Orang 2 — Penjelasan Inti Kriptografi (`src/crypto/*`)
- **File yang dibuka di VS Code saat menjelaskan:**
  - `src/crypto/charset.js` (`CHARSET_SIZE = 94`, `safeMod`, `encodeAsciiSafe`)
  - `src/crypto/caesar.js` & `src/crypto/vigenere.js` (`mod 26` *case-preserving* + *passthrough*)
  - `src/crypto/dynamicSub.js` (`encryptDynamicSub`, `computeKeyFold`, `encryptRollingBody`)
  - `src/crypto/cipherFactory.js` (prefix `CSR::`, `VIG::`, `DYN::`)
- **Poin Penjelasan Singkat:**
  1. Kita pakai **100% substitusi modular murni** (tanpa SHA-256, MD5, HMAC, atau `crypto.subtle`).
  2. Pembanding klasik (`caesar.js`, `vigenere.js`) bekerja di `mod 26` (hanya huruf A–Z; angka dan tanda baca dibiarkan lewat -> menyebabkan *Format Leakage*).
  3. Algoritma utama (`dynamicSub.js`) bekerja di **94 printable ASCII non-spasi (`33–126`)** agar kode bebas spasi dan kebal `.trim()`. Setiap ciphertext punya 3 bagian: `encSalt` (4 kar) + `encHeader` `"AUTH"` (4 kar dengan `computeKeyFold`) + `encBody` (JSON dengan gulir **`4 * R mod 94`**).

### Orang 3 — Penjelasan Keamanan, Logika Aplikasi & Arsitektur (`src/security/*`, `src/core/*`, `src/ui/*`)
- **File yang dibuka di VS Code saat menjelaskan:**
  - `src/security/integrityGuard.js` (`verifyProductCode`, `claimedTokens`)
  - `src/security/frequencyAnalyzer.js` (`analyzeCiphertextTraffic`, `calculateAvalancheRate`, `detectFormatLeakage`)
  - `src/security/bruteForceSim.js` (`runCaesarBruteForce`)
  - `src/core/authService.js`, `src/core/productService.js`, `src/core/storageAdapter.js`
  - `src/ui/domContract.js`, `src/ui/renderer.js` (`textContent` anti-XSS)
- **Poin Penjelasan Singkat:**
  1. **Zero DOM** di `src/crypto/` dan `src/security/`: murni logika matematika sehingga siap pindah ke Node.js backend.
  2. `integrityGuard.js` membedakan secara pasti **`INVALID_KEY`** (header `"AUTH"` salah), **`TAMPERED_CODE`** (header lolos tapi JSON body hancur karena efek gulir `4 * R`), dan **`CLONED_CODE`** (token `salt:ts` sudah tercatat di `Map`), ditambah status **`REVOKED_CODE`** dari `productService.js`.
  3. Seluruh output teks ke layar memakai `textContent` (`renderer.js`), menolak XSS `<script>`.

---

## 3. Antisipasi Pertanyaan Dosen & Jawaban Siap Pakai (Plus Letak Kode)

1. **Tanya: "Kenapa bukan pakai SHA-256 atau AES saja?"**
   - **Jawab:** Tema proyek adalah mendalami mekanika **Substitution Cipher** secara murni (`mod 26` dan `mod 94`). Larangan `crypto.subtle`/hash memaksa kami merancang autentikasi kunci & deteksi manipulasi murni dari aritmetika modular (`encSalt` + `encHeader "AUTH"` + `rollingState`).

2. **Tanya: "Bagaimana aplikasi tahu bedanya Kunci Salah (`INVALID_KEY`) dan Isi Diubah (`TAMPERED_CODE`) tanpa hash?"**
   - **Jawab & Tunjukkan `src/crypto/dynamicSub.js` (fungsi `decryptDynamicSub` & `computeKeyFold`):**
     - 4 karakter pertama (`encSalt`) memulihkan `salt` acak dan `R0`.
     - 4 karakter berikutnya (`encHeader`) harus pulih menjadi string tetap `"AUTH"`. Jika gagal di sini -> pasti **`INVALID_KEY`** (karena `computeKeyFold` mengikat seluruh karakter & panjang kunci ke header).
     - Jika `"AUTH"` cocok (kunci 100% benar), tetapi bagian `encBody` gagal di-`JSON.parse()` atau `tag !== "VERIFIED"` -> pasti **`TAMPERED_CODE`**.

3. **Tanya: "Kenapa rumus gulirnya pakai `4 * R` di `mod 94`, kenapa tidak `R` biasa saja?"**
   - **Jawab & Tunjukkan `encryptRollingBody` di `src/crypto/dynamicSub.js`:**
     - Jika pakai `1 * R`, perubahan `+\delta` pada `C_i` menyebabkan `P_i` bergeser `+\delta`, `R_{i+1}` bergeser `+\delta`, lalu `P_{i+1}` bergeser `-\delta` sehingga di `R_{i+2}` saling meniadakan (*self-cancellation* = 0)!
     - Dengan `4 * R`, selisihnya menjadi `4(+\delta) + (-\delta) = 3\delta` sehingga galat merambat sebagai $3^k \cdot \delta \bmod 94$. Karena $94 = 2 \times 47$ dan $\gcd(3, 94) = 1$, tidak ada mutasi (termasuk $\delta = 47$) yang bisa membatalkan dirinya sendiri.

4. **Tanya: "Kalau spasi di awal/akhir ikut ke-copy oleh pembeli saat paste, apakah rusak?"**
   - **Jawab & Tunjukkan `src/crypto/charset.js` (`33–126`) & `parseTagCode` di `src/crypto/cipherFactory.js`:**
     - `dynamicSub.js` hanya memakai karakter ASCII `33` (`!`) sampai `126` (`~`), jadi **nol spasi** di dalam ciphertext (`encodeAsciiSafe` mengubah spasi menjadi `%20`). Saat Pembeli menempel kode, `parseTagCode` melakukan `.trim()` dengan aman.

5. **Tanya: "Kalau pesan/nama produk ada emoji atau simbol aneh, apakah error?"**
   - **Jawab & Tunjukkan `encodeAsciiSafe` & `decodeAsciiSafe` di `src/crypto/charset.js`:**
     - Karakter di luar `33–126` diubah dulu menjadi UTF-8 percent-encoding (`%XX`) via `TextEncoder` sebelum dienkripsi, lalu dikembalikan utuh setelah dekripsi.

---

## 4. Notes Worst Case & Potensi Error Jika Diuji Ekstrem

- **Worst Case 1 — Data `localStorage` rusak / penuh atau JSON impor sembarangan:**
  - **Penanganan:** Seluruh `localStorage.getItem/setItem` dan `JSON.parse()` di `src/core/storageAdapter.js` dibungkus `try-catch`. Jika rusak, state otomatis dipulihkan ke 3 produk *pre-seed* tanpa layar putih (*blank screen*).
- **Worst Case 2 — Input tag disisipi XSS (`<script>alert(1)</script>`):**
  - **Penanganan:** Semua elemen di `src/ui/renderer.js` wajib memakai `.textContent`, bukan `.innerHTML`, sehingga tag script tampil sebagai teks biasa.
- **Worst Case 3 — Tamper pada `DYN::` dilakukan tepat di 8 karakter awal (`encSalt`/`encHeader`), bukan di `encBody`:**
  - **Catatan jujur saat ditanya dosen:** Karena 8 karakter awal adalah pembawa `salt` dan `"AUTH"`, jika penyerang mengutak-atik 8 karakter pertama ini, sistem membacanya sebagai **`INVALID_KEY`** (bukan `TAMPERED_CODE`) karena verifikasi header `"AUTH"` gagal lebih dulu. Itu sebabnya fitur `Mutasi Body` menguji indeks `>= 8`.
- **Worst Case 4 — Tamper pada mode klasik (`CSR::` / `VIG::`) hanya mengubah 1 digit angka di dalam harga (mis. `Rp3.250.000` -> `Rp9.250.000`):**
  - **Catatan jujur (nilai tambah akademik!):** Pada Caesar/Vigenère, JSON tetap valid dan harga berubah diam-diam tanpa terdeteksi karena mode klasik memang **tidak punya header integritas/autokey**. Ini membuktikan keunggulan `DYN::`.
- **Worst Case 5 — Dibuka langsung lewat `file://` atau *Incognito* tanpa storage:**
  - Browser memblokir ES6 Module di `file://` (wajib lewat HTTP server seperti `python3 -m http.server 5500`), sedangkan di mode Incognito saat tab ditutup data `localStorage` ikut terhapus.

---

## 5. Notes Mengapa Layak Disebut Aplikasi & Rencana Pengembangan Lanjutan

- **Alasan Layak Disebut Aplikasi (Bukan Sekadar Kalkulator Cipher):**
  1. Punya **otorisasi multi-peran** (`ADMIN_PABRIK` vs `PEMBELI` di `authService.js`).
  2. Punya **siklus bisnis tertutup**: penerbitan katalog -> verifikasi pembeli -> pencatatan kepemilikan (**Koleksi Barang Asli Saya**) -> pencetakan sertifikat (`@media print`) -> pencabutan tag (`REVOKED_CODE`) -> log insiden & pelaporan toko penjual kembali ke Admin.
  3. Punya **jejak audit** (*Lifecycle Trail*: `DITERBITKAN`, `DIKLAIM`, `PERCOBAAN_KLONING`, `DICABUT`) dan persistensi JSON (`localStorage` + Export/Import).
- **Rencana Pengembangan Lanjutan (Jika Diperluas ke Produksi Nyata):**
  1. **Backend & Database Terpusat:** Memindahkan `src/crypto/` dan `src/security/` (yang sudah 0% DOM) langsung ke server Node.js/Express + PostgreSQL agar token `claimedTokens` tersimpan secara global antar-perangkat, bukan per browser.
  2. **Pencetakan & Pemindaian QR Visual Nyata:** Mengintegrasikan generator gambar QR (mis. `qrcode.js`) untuk kode teks padat `DYN::...` serta kamera WebRTC (`BarcodeDetector` / `html5-qrcode`) pada Portal Pembeli.
  3. **Manajemen Banyak Brand & Rotasi Kunci:** Menyimpan kunci per *Brand ID* dan mendukung otentikasi JWT / OAuth di `authService.js`.
