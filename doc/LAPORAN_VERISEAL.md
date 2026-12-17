# Laporan Proyek Mata Kuliah Keamanan Siber: VeriSeal

**Judul Aplikasi:** VeriSeal — Sistem Verifikasi Keaslian Barang Mewah Berbasis Pure Substitution Cipher
**Teknologi:** HTML5 Semantik, Vanilla CSS, dan JavaScript ES6 Modules (Tanpa Build Step)

---

## 1. Pendahuluan & Latar Belakang Anti-Pemalsuan Barang Mewah

Peredaran barang mewah tiruan (*counterfeit*) di pasar sekunder menimbulkan kerugian finansial bagi konsumen sekaligus merusak reputasi produsen resmi. Label verifikasi konvensional yang hanya menempelkan nomor seri statis atau tautan terbuka mudah dibaca, ditebak polanya, maupun digandakan (*cloned*) ke produk palsu. Di sisi lain, implementasi kriptografi klasik dalam perkuliahan sering berhenti pada konversi teks satu arah tanpa memperlihatkan dampak kebocoran format, manipulasi isi, maupun alur operasional lintas peran.

**VeriSeal** dikembangkan untuk menjembatani kedua kebutuhan tersebut: membangun aplikasi web registrasi dan verifikasi tag keaslian produk mewah yang lengkap siklus bisnisnya (*closed-loop*), membandingkan cipher klasik (`Caesar` dan `Vigenere` mod 26) terhadap algoritma substitusi dinamis (**Dynamic Salted Autokey Substitution** mod 94). Seluruh mesin kriptografi dijalankan 100% menggunakan operasi substitusi modular murni tanpa fungsi hash (`SHA-256`, `MD5`, `HMAC`) maupun API kriptografi bawaan (`crypto.subtle`).

Tujuan proyek ini adalah:
1. Merancang sistem tag keaslian berbasis kode teks padat bebas spasi yang melindungi kerahasiaan data barang, keaslian kunci produsen, keutuhan isi, keunikan klaim pertama, serta kendali pencabutan tag (`REVOKED_CODE`).
2. Membuktikan secara empiris melalui tab Audit Keamanan Cipher mengapa cipher klasik rentan terhadap *Format Leakage*, analisis frekuensi, dan *Brute Force* 26 pergeseran.
3. Menghasilkan sistem lintas-peran yang utuh dari pencetakan tag pabrik, penyimpanan koleksi milik pembeli, pencetakan sertifikat keaslian, hingga pelaporan toko mencurigakan kembali ke Admin Pabrik.

---

## 2. Studi Kasus & Alur Role-Based (Admin Pabrik vs Pembeli)

VeriSeal memodelkan siklus hidup tag keaslian produk antara dua peran terpisah dalam satu aplikasi SPA berbasis sesi (`sessionStorage` dan `localStorage`):

1. **Gerbang Login (`view-login`):** Pengguna masuk sebagai **Admin Pabrik** (`admin`/`admin123`) atau **Portal Pembeli** (`pembeli`/`user123`). Hak akses dijaga di `src/core/authService.js` sehingga fungsi penerbitan produk, penarikan tag, dan manajemen storage ditolak apabila peran aktif bukan `ADMIN_PABRIK`.
2. **Smart Pre-Seeding (Data Awal Siap Uji):** Saat pertama kali dibuka atau setelah *Reset Data*, sistem menerbitkan 3 produk contoh terenkripsi `DYN::` (`Air Jordan 1 Retro High` berstatus belum diklaim, `Hermès Birkin 30` berstatus sudah diklaim sekaligus masuk ke koleksi pembeli, dan `Rolex Submariner Date` berstatus dicabut/`REVOKED`).
3. **Workspace Admin Pabrik (`view-admin`, 3 Tab):**
   - **Tab 1 (Tambah Produk & Generator Kode):** Mengisi data produk, memilih algoritma dan `Brand Master Key`, serta mencetak kode tunggal atau 5x Batch.
   - **Tab 2 (Katalog & Status Klaim):** Menampilkan 4 counter operasional aktual, pencarian nama/nomor seri, filter kategori, tabel katalog lengkap dengan *Lifecycle Trail* (`DITERBITKAN`, `DIKLAIM`, `PERCOBAAN_KLONING`, `DICABUT`, `DIPULIHKAN`), tombol `Tarik Tag (Revoke)`, Log Insiden Pemalsuan + Laporan Penjual, serta inspektor `localStorage` dan Export/Import JSON.
   - **Tab 3 (Audit Keamanan Cipher — Internal QA):** Menyediakan detektor *Format Leakage*, histogram frekuensi, Shannon Entropy, Avalanche %, *Caesar Brute Force* 26 shift, dan simulasi mutasi isi (+1 serta delta 47).
4. **Portal Pembeli / Verifier (`view-buyer`):** Pembeli menempelkan kode tag kemasan untuk memperoleh Kartu Sertifikat (`AUTHENTIC`, `CLONED_CODE`, `TAMPERED_CODE`, `INVALID_KEY`, `REVOKED_CODE`, atau `INVALID_FORMAT`). Jika `AUTHENTIC`, pembeli dapat mencetak/menyimpan PDF sertifikat dan barang otomatis masuk ke panel **Koleksi Barang Asli Saya**. Jika terdeteksi ancaman pemalsuan/kloning/pencabutan, muncul form **Laporkan Penjual ke Produsen** yang meneruskan nama toko dan catatan langsung ke Log Insiden Admin.

### Diagram Alur Sistem (Teks)

```text
[1. Gerbang Login (admin / pembeli)]
       |
       +--> ADMIN_PABRIK --> [Tab 1: Generator Kode + Master Key]
       |                           |
       |                           v
       |                     Enkripsi Pure Substitution (DYN:: / VIG:: / CSR::)
       |                           |
       |                           v
       |                     [Tab 2: Katalog, Lifecycle, Revoke & Log Insiden]
       |                     [Tab 3: Audit Keamanan Cipher (Internal QA)]
       |
       +--> PEMBELI -------> [Portal Pembeli: Input Kode Tag]
                                   |
                                   v
                       Parse Prefix -> Validasi Kunci & Header "AUTH"
                                   |
                                   v
                       Dekripsi Rolling Body -> Cek Revoke & Token salt:ts
                                   |
            +----------------------+----------------------+
            |                      |                      |
            v                      v                      v
       [AUTHENTIC]           [REVOKED_CODE]     [CLONED / TAMPERED / INVALID_KEY]
  (Simpan Koleksi Saya    (Produk dicabut/hilang) (Catat Log Insiden Otomatis
   + Tombol Cetak PDF)              |              + Form Lapor Penjual ke Admin)
                                    +--------------+
                                                   |
                                                   v
                                    [Tampil di Log Insiden Dasbor Admin]
```

---

## 3. Inti Materi Kriptografi: 100% Pure Substitution (`mod 26` ke `mod 94`)

Seluruh operasi aritmetika modular memakai pembantu modulo positif untuk mencegah bug nilai negatif JavaScript:

```text
safeMod(n, m) = ((n % m) + m) % m
```

### A. Mode Pembanding Klasik: Caesar & Vigenere (`A-Z`, mod 26, Case-Preserving)
- **Caesar (`CSR::`):** `C_i = (P_i + K) mod 26`, dekripsi `P_i = safeMod(C_i - K, 26)` dengan syarat `safeMod(K, 26) != 0`.
- **Vigenere (`VIG::`):** `C_i = (P_i + K_{j mod m}) mod 26` dengan kunci wajib huruf `A-Z`.
- Kedua mode mempertahankan huruf besar/kecil (*case-preserving*) sehingga key JSON produk pulih dalam huruf kecil saat dekripsi, sementara angka seri, harga, tanda baca, dan kurung kurawal dibiarkan *passthrough*. Hal ini secara nyata memperlihatkan celah **Format Leakage**.

### B. Algoritma Utama: Dynamic Salted Autokey Substitution (`DYN::`, mod 94 Non-Spasi)
Untuk mencegah kegagalan salin-tempel akibat spasi terpotong saat verifikasi manual, ruang karakter ditetapkan pada **94 printable ASCII non-spasi** (kode `33 '!'` sampai `126 '~'`):

```text
idx(ch) = ch.charCodeAt(0) - 33,    chr(i) = String.fromCharCode(safeMod(i, 94) + 33)
```

Spasi (`%20`), `%` (`%25`), baris baru (`%0A`), dan Unicode/emoji disandikan secara *lossless* oleh `encodeAsciiSafe()` dan dipulihkan kembali lewat `decodeAsciiSafe()`.

Setiap kode `DYN::` tersusun atas tiga bagian (`encSalt + encHeader + encBody`):

1. **Salt Header (`encSalt`, 4 karakter):**
   Empat karakter acak `S_0..S_3` dari ASCII-94 dienkripsi dengan `masterKey` (panjang `L`, min. 3 karakter ASCII `33–126`):
   ```text
   encSalt[j]   = chr((idx(S_j) + idx(masterKey[j % L])) mod 94),   j = 0..3
   effectiveKey = masterKey + salt   (panjang m = L + 4)
   R0           = (idx(S_0) + idx(S_1) + idx(S_2) + idx(S_3)) mod 94
   ```

2. **Key-Check Header (`encHeader`, 4 karakter dari `"AUTH"`):**
   Menggunakan fungsi bobot posisi `computeKeyFold` atas seluruh panjang dan karakter `masterKey`:
   ```text
   keyFold(j)   = (L * (j + 1) + sum_{k=0..L-1}((idx(masterKey[k]) + 1) * (k + j + 1))) mod 94
   encHeader[j] = chr((idx("AUTH"[j]) + idx(effectiveKey[j % m]) + R0 + keyFold(j)) mod 94)
   ```
   Perubahan satu huruf di posisi mana pun pada `masterKey` atau perubahan panjang kunci langsung menggagalkan pemulihan `"AUTH"` dan memicu **`INVALID_KEY`**.

3. **Encrypted JSON Body (`encBody`, Rolling Autokey dengan Koefisien `4 * R`):**
   Payload JSON `{"p":..., "c":..., "sn":..., "b":..., "pr":..., "ts":..., "tag":"VERIFIED"}` dienkripsi memakai status gulir `R`:
   ```text
   Enkripsi:
     C_i    = (P_i + K_i + R) mod 94
     R_next = (4 * R + P_i + i + 1) mod 94

   Dekripsi:
     P_i    = safeMod(C_i - K_i - R, 94)
     R_next = (4 * R + P_i + i + 1) mod 94
   ```
   **Bukti Matematis Anti Self-Cancellation pada mod 94:**
   Mutasi sebesar `delta` pada karakter `C_i` menggeser `P_i` dan `R_{i+1}` sebesar `+delta`, lalu menggeser `P_{i+1}` sebesar `-delta`. Akibatnya state berikutnya bergeser sebesar `4*(+delta) + (-delta) = 3*delta`, sehingga galat merambat ke seluruh sisa payload sebagai `3^k * delta mod 94`. Karena `94 = 2 * 47` dan `gcd(3, 94) = 1`, tidak ada satu pun `delta` dalam `[1..93]`—termasuk titik tengah `delta = 47`—yang mengalami *self-cancellation*. Validasi JSON dan tag `"VERIFIED"` pasti gagal sehingga memicu **`TAMPERED_CODE`**.

4. **Anti-Cloning & Pencabutan Produk:**
   Token `salt + ":" + ts` disimpan persisten pada `localStorage` untuk mendeteksi **`CLONED_CODE`**. Selain itu, lapisan layanan bisnis memeriksa status pencabutan pabrik (`revoked === true`) untuk menolak verifikasi barang hilang/dicabut dengan **`REVOKED_CODE`**.

---

## 4. Karakteristik Sistem sebagai Aplikasi Fungsional Utuh

1. **Siklus Bisnis Tertutup Lintas Peran:** Pendaftaran pabrik -> verifikasi pembeli -> koleksi barang asli / pelaporan penjual -> dasbor insiden & penarikan tag oleh pabrik berjalan terhubung dalam satu state persisten.
2. **Kontrol Akses Programatis:** Sesi peran dipertahankan di `sessionStorage`, dan aksi sensitif Admin dijaga oleh `assertAdminRole()`.
3. **Jejak Siklus Hidup & Pencabutan Tag:** Setiap produk merekam riwayat kejadian (`DITERBITKAN`, `DIKLAIM`, `PERCOBAAN_KLONING`, `DICABUT`, `DIPULIHKAN`) dan dapat ditarik sewaktu-waktu.
4. **Cetak Sertifikat Resmi & Pemulihan Storage:** Pembeli sah mendapat tombol cetak sertifikat bersih via `@media print`, sementara data `localStorage` serta berkas Export/Import JSON dilindungi `try-catch` dengan pemulihan otomatis ke data awal apabila korup.

---

## 5. Blueprint Arsitektur, Manajemen Folder & Clean Code

### Struktur Direktori Final
```text
Projek-Keamanan-Syber/
├── index.html
├── README.md
├── assets/
│   └── styles/
│       └── main.css
├── doc/
│   ├── LAPORAN_VERISEAL.md
│   ├── LAPORAN_VERISEAL.docx
│   ├── NOTES_PRESENTASI_DOSEN.md
│   └── UI_MERGE_CONTRACT.md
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
    │   ├── authService.js
    │   ├── productService.js
    │   └── storageAdapter.js
    └── ui/
        ├── domContract.js
        └── renderer.js
```

### Penerapan Clean Code, Anti-XSS & Strategi Merge-Safe
- **Isolasi Zero-DOM:** Seluruh modul `src/crypto/` dan `src/security/` tetap 100% bebas `document`, `window`, `localStorage`, maupun `sessionStorage`.
- **Kontrak Null-Safe:** `src/ui/domContract.js` memisahkan selektor inti dan selektor addendum; apabila elemen baru belum terpasang pada HTML hasil penggabungan UI eksternal, `renderer.js` dan `main.js` melewatinya tanpa error.
- **Anti-XSS Mutlak:** Seluruh teks dinamis (produk, laporan toko, log insiden, riwayat) dirender memakai `textContent` dan `replaceChildren()`, tanpa `innerHTML`.

---

## 6. Matriks Hasil Pengujian Aktual (`SYS-01..10` & `SEC-01..06`)

Seluruh skenario telah diverifikasi melalui pengujian otomatis Node.js serta eksekusi antarmuka langsung pada Google Chrome (`1440x900`, `0` console error, `0` console warning, `0` horizontal overflow). Pasca-penggabungan tampilan Porcelain Claymorphism (`commit 6a88b8e`), seluruh `85/85` kontrak `data-js`, pemeriksaan sintaks ES6, serta skenario integrasi DOM end-to-end (`SYS-08`, `SYS-09`, `SYS-10`, dan `SEC-03` `delta = 47`) diverifikasi ulang 100% lulus melalui Node.js DOM harness.

| ID Uji | Skenario Pengujian | Hasil Aktual Terverifikasi | Status |
| :--- | :--- | :--- | :--- |
| SYS-01 | Login salah ditolak; login Admin/Pembeli membuka view peran; sesi bertahan saat `F5`; aksi Admin diblokir jika bukan `ADMIN_PABRIK` | Di Chrome login salah menampilkan pesan error; sesi bertahan pasca-`F5`; di Node.js `assertAdminRole` & `toggleRevokeProduct` menolak akun Pembeli. | Lulus |
| SYS-02 | Kode `DYN::` bebas spasi (`33–126`) dan tahan spasi berlebih di awal/akhir saat ditempel Pembeli | Kode `DYN::` di Chrome tidak memiliki spasi; kode dengan spasi berlebih di awal/akhir tetap menghasilkan `AUTHENTIC`. | Lulus |
| SYS-03 | Round-trip campuran & non-ASCII (`Tas Hermès #01 — Rp150.000.000 🔒`) | Nama produk, aksen `è`, dan emoji pulih 100% identik di Kartu Sertifikat Pembeli serta di Node.js. | Lulus |
| SYS-04 | Validasi input kosong dan aturan kunci per mode (`caesar` mod 26 != 0, `vigenere` A-Z, `dynamic-sub` min. 3 kar non-spasi) | Input kunci `AB C` ditolak di UI (`Brand Master Key tidak boleh mengandung spasi`); seluruh aturan form & kunci lulus di Node.js. | Lulus |
| SYS-05 | Sinkronisasi kunci merek Admin ke Portal Pembeli & penolakan kode tanpa prefix (`INVALID_FORMAT`) | Kunci pabrik otomatis tersinkron ke Pembeli; input kode tanpa prefix memicu `INVALID_FORMAT` tanpa error console. | Lulus |
| SYS-06 | Anti-XSS pada Nama Produk, kotak Verifikasi Pembeli, dan input Laporan Penjual (`<script>alert(...)</script>`) | Di Chrome tidak ada dialog script yang berjalan; seluruh tag tampil sebagai teks biasa melalui `textContent`. | Lulus |
| SYS-07 | Status klaim dan token anti-kloning bertahan pasca-`F5` & ganti akun; pemulihan aman terhadap `localStorage` dan JSON korup | Status `SUDAH DIKLAIM` dan deteksi `CLONED_CODE` bertahan setelah `F5`; JSON korup ditangani `try-catch` di `storageAdapter.js`. | Lulus |
| SYS-08 | Smart Pre-Seeding 3 produk awal saat kunjungan pertama/Reset serta pencarian nama/seri & filter kategori di Tab 2 | Di Chrome kunjungan awal & Reset langsung memuat `3` produk (`1` claimed, `1` revoked); pencarian `AJ1-SEED` & filter `Tas` menyaring menjadi `1 / 3 Produk`. | Lulus |
| SYS-09 | Fitur `Revoke` menghasilkan `REVOKED_CODE`, mencatat insiden otomatis, menerima laporan nama toko Pembeli (termasuk uji XSS), & memperbarui counter | Di Chrome verifikasi `Rolex Submariner Date` memicu `REVOKED_CODE`; laporan toko `<script>alert('Toko')</script>` tampil aman di Log Insiden Admin & counter `stat-total-incidents` menjadi `1`; `Revoke` pada `AJ1-SEED-001` memperbarui `stat-revoked-products` menjadi `2` serta lifecycle `DICABUT`. | Lulus |
| SYS-10 | Koleksi Barang Asli Pembeli bertahan saat `F5`, tombol cetak sertifikat tampil khusus saat `AUTHENTIC`, & kontrak DOM baru *null-safe* | Di Chrome koleksi menyimpan `Air Jordan 1 Retro High` & `Hermès Birkin 30` lintas `F5`; tombol cetak tampil khusus saat `AUTHENTIC`; di Node.js penghapusan seluruh 14 elemen addendum tetap berjalan tanpa error. | Lulus |
| SEC-01 | Auto Brute Force 26 shift pada kode `CSR::` (< 5 ms) dan sorotan kandidat terbaca | Di Chrome selesai dalam `1.40 ms` (`0.757 ms` di Node.js) dengan kandidat `Shift +3` (`Skor 621.24 [Terbaik]`) memulihkan JSON produk. | Lulus |
| SEC-02 | Generate 5x Batch membandingkan Format Leakage, frekuensi, dan Shannon Entropy (`CSR::` vs `DYN::`) | Di Chrome: `caesar` mencatat entropi `4.786 bit/karakter` disertai alert *Format Leakage*; `dynamic-sub` mencapai `6.426 bit/karakter` dengan 94 simbol unik dan 0 kebocoran format. | Lulus |
| SEC-03 | Mutasi 1 karakter pada seluruh indeks `encBody` (termasuk `delta = 47`) pada mode `mod 94` | Di Chrome `btn-lab-tamper-47` memicu `TAMPERED_CODE`; di Node.js uji 175 indeks `encBody` x 2 delta (`+1` dan `+47`) = 350 mutasi 100% memicu `TAMPERED_CODE`. | Lulus |
| SEC-04 | Pengubahan 1 huruf atau panjang kunci verifier | Mengganti kunci pada verifier memicu `INVALID_KEY` melalui `computeKeyFold` di Chrome maupun Node.js. | Lulus |
| SEC-05 | Verifikasi ulang kode `DYN::` yang sudah diklaim (`CLONED_CODE`) | Verifikasi kedua atas kode terkloning di Chrome (termasuk setelah `F5`) menghasilkan `CLONED_CODE` dengan mempertahankan `Waktu Klaim Pertama`. | Lulus |
| SEC-06 | Pengukuran persentase Avalanche pada dua kode `DYN::` berurutan | Di Chrome tercatat `100.0% (153/153 kar)` pada audit batch (dan `99.5%` di Node.js), melampaui ambang >85%. | Lulus |

---

## 7. Panduan Pembagian Presentasi (2 Logika + 1 Live Demo)

1. **Presenter 1 — Arsitektur Kriptografi (`src/crypto/`):** Menjelaskan evolusi `mod 26` ke `mod 94` non-spasi, `encodeAsciiSafe`, format 3 bagian (`encSalt` + `"AUTH"` + `encBody`), `computeKeyFold`, dan pembuktian koefisien `4 * R`.
2. **Presenter 2 — Keamanan, Kriptanalisis & Layanan Inti (`src/security/`, `src/core/`):** Menjelaskan analisis frekuensi, Shannon Entropy, Avalanche %, Brute Force Caesar, `IntegrityGuard`, *pre-seeding*, status `REVOKED_CODE`, *lifecycle trail*, Log Insiden, dan Koleksi Pembeli.
3. **Presenter 3 — Eksekutor Live Demo (`index.html`, `src/ui/`):** Memandu demo langsung lintas peran: Admin (cek 3 produk *pre-seed*, pencarian/filter, Tab 3 Audit QA Brute Force & Mutasi `delta = 47`) -> Pembeli (verifikasi `AUTHENTIC` + Cetak PDF + Koleksi Saya -> `REVOKED_CODE` + Lapor Penjual) -> kembali ke Admin (cek Log Insiden + Laporan Penjual + `Tarik Tag (Revoke)`).

---

## 8. Kesimpulan & Tujuan yang Tercapai

VeriSeal berhasil mewujudkan aplikasi verifikasi keaslian barang mewah yang menyeluruh (*closed-loop*) berbasis 100% substitusi modular murni tanpa fungsi hash maupun API kriptografi bawaan. Pengujian di Node.js dan Chrome DevTools memastikan seluruh 10 skenario fungsional (`SYS-01` s.d. `SYS-10`) serta 6 skenario kriptanalisis (`SEC-01` s.d. `SEC-06`) lulus dengan nol error Console.

Penerapan ruang ASCII-94 non-spasi, koefisien gulir `4 * R mod 94`, penyimpanan koleksi pembeli, pencabutan tag (`REVOKED_CODE`), pelaporan penjual otomatis, serta kontrak UI *null-safe* membuat sistem siap didemonstrasikan maupun digabungkan dengan pembaruan antarmuka tim secara aman.

---

## 9. Lampiran Visual Aplikasi

[SLOT LAMPIRAN SCREENSHOT UI FINAL — DIISI SETELAH MERGE UI]
