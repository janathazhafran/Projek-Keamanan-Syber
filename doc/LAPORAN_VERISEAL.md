# Laporan Proyek Mata Kuliah Keamanan Siber: VeriSeal

**Judul Aplikasi:** VeriSeal — Sistem Verifikasi Keaslian Barang Mewah Berbasis Pure Substitution Cipher
**Teknologi:** HTML5 Semantik, Vanilla CSS, dan JavaScript ES6 Modules (Tanpa Build Step)

---

## 1. Pendahuluan & Latar Belakang Anti-Pemalsuan Barang Mewah

Peredaran barang mewah tiruan (*counterfeit*) di pasar sekunder menimbulkan kerugian finansial bagi konsumen sekaligus merusak reputasi produsen resmi. Banyak label verifikasi konvensional hanya menempelkan nomor seri statis atau tautan terbuka yang mudah dibaca, ditebak polanya, serta digandakan (*cloned*) ke produk palsu. Di sisi lain, implementasi kriptografi klasik dalam perkuliahan sering berhenti pada alat konversi teks sederhana tanpa menunjukkan dampak nyata dari kebocoran format maupun modifikasi data.

**VeriSeal** dikembangkan untuk menjembatani kedua kebutuhan tersebut: membangun aplikasi web registrasi dan verifikasi tag keaslian produk mewah yang fungsional dengan membandingkan cipher klasik (`Caesar` dan `Vigenere` $\bmod 26$) terhadap algoritma substitusi dinamis (**Dynamic Salted Autokey Substitution** $\bmod 94$). Seluruh sistem berjalan 100% menggunakan operasi substitusi modular murni tanpa fungsi hash (`SHA-256`, `MD5`, `HMAC`) maupun API kriptografi bawaan (`crypto.subtle`).

Tujuan proyek ini adalah:
1. Merancang sistem tag keaslian berbasis kode teks padat (siap ditempel ke kemasan/QR) yang melindungi kerahasiaan data produk, keaslian kunci produsen, keutuhan isi, serta keunikan klaim pertama.
2. Membuktikan secara langsung melalui Laboratorium Kriptanalisis mengapa cipher substitusi klasik rentan terhadap *Format Leakage*, analisis frekuensi, dan *Brute Force* 26 pergeseran.
3. Menghasilkan struktur kode modular dengan pemisahan murni antara logika kriptografi, keamanan, layanan bisnis, dan antarmuka berbasis peran.

---

## 2. Studi Kasus & Alur Role-Based (Admin Pabrik vs Pembeli)

VeriSeal memodelkan alur registrasi hingga verifikasi produk antara dua peran terpisah dalam satu aplikasi SPA berbasis sesi (`sessionStorage` dan `localStorage`):

1. **Gerbang Login (`view-login`):** Pengguna masuk menggunakan kredensial peran masing-masing (`admin`/`admin123` sebagai **Admin Pabrik**, atau `pembeli`/`user123` sebagai **Portal Pembeli**). Hak akses dikawal secara programatis di `src/core/authService.js` sehingga aksi sensitif pabrik ditolak apabila peran bukan `ADMIN_PABRIK`.
2. **Workspace Admin Pabrik (`view-admin`, 3 Tab):**
   - **Tab 1 (Tambah Produk & Generator Kode):** Admin mengisi data barang (`Nama Produk`, `Kategori`, `Nomor Seri`, `Batch Produksi`, `Harga`), menentukan mode cipher serta `Brand Master Key`, lalu mencetak kode tag berprefix (`DYN::`, `VIG::`, atau `CSR::`) maupun mencetak **5x Batch** sekaligus.
   - **Tab 2 (Katalog & Status Klaim):** Menampilkan tabel seluruh produk yang pernah diterbitkan beserta status klaim langsung (`BELUM DIKLAIM` atau `SUDAH DIKLAIM`) dan inspeksi penyimpanan persisten (`localStorage`, Export/Import JSON, dan Reset).
   - **Tab 3 (Lab Uji Serangan):** Menyediakan simulasi analisis frekuensi, Shannon Entropy, persentase Avalanche, deteksi Format Leakage, Caesar Brute Force 26 shift, serta simulasi mutasi isi paket (+1 dan $\delta = 47$).
3. **Portal Pembeli / Verifier (`view-buyer`):** Pembeli menempelkan kode tag dari kemasan barang secara manual (tanpa ketergantungan kamera eksternal) untuk memperoleh sertifikat status: `AUTHENTIC`, `CLONED_CODE`, `TAMPERED_CODE`, `INVALID_KEY`, atau `INVALID_FORMAT`.

### Diagram Alur Sistem (Teks)

```text
[1. Gerbang Login]
       |
       +--> Peran ADMIN_PABRIK --> [Tab 1: Form Produk + Master Key]
       |                                  |
       |                                  v
       |                     Enkripsi Pure Substitution
       |                     (DYN:: mod 94 / VIG:: / CSR:: mod 26)
       |                                  |
       |                                  v
       |                     Simpan Katalog & Master Key (localStorage)
       |                     [Tab 2: Katalog] & [Tab 3: Lab Uji Serangan]
       |
       +--> Peran PEMBELI --------> [Portal Pembeli: Input Kode Tag]
                                          |
                                          v
                              Parse Prefix -> Validasi Kunci & Header "AUTH"
                                          |
                                          v
                              Dekripsi Rolling Body & Cek Token salt:ts (Map)
                                          |
                   +----------------------+----------------------+
                   |                      |                      |
                   v                      v                      v
              [AUTHENTIC]           [CLONED_CODE]     [TAMPERED_CODE / INVALID_KEY]
      (Klaim ke-1 dicatat)   (Token salt:ts sudah ada)   (Isi rusak / kunci salah)
```

---

## 3. Inti Materi Kriptografi: 100% Pure Substitution (`mod 26` ke `mod 94`)

Seluruh perhitungan aritmetika modular menggunakan pembantu modulo positif untuk mencegah nilai negatif di JavaScript:

```text
safeMod(n, m) = ((n % m) + m) % m
```

### A. Mode Pembanding Klasik: Caesar & Vigenere (`A-Z`, mod 26, Case-Preserving)
- **Caesar (`CSR::`):** `C_i = (P_i + K) mod 26`, dekripsi `P_i = safeMod(C_i - K, 26)` dengan syarat `safeMod(K, 26) != 0`.
- **Vigenere (`VIG::`):** `C_i = (P_i + K_{j mod m}) mod 26` dengan kunci wajib alfabet `A-Z`.
- Kedua mode mempertahankan huruf besar/kecil (*case-preserving*) agar key JSON (`"p"`, `"c"`, `"sn"`, `"b"`, `"pr"`, `"ts"`) pulih dalam huruf kecil saat dekripsi, sementara angka seri, harga, tanda baca, dan kurung kurawal dibiarkan lewat (*passthrough*). Hal ini secara nyata memperlihatkan kelemahan **Format Leakage** ketika dibandingkan dengan mode utama.

### B. Algoritma Utama: Dynamic Salted Autokey Substitution (`DYN::`, mod 94 Non-Spasi)
Agar kode produk aman disalin secara manual oleh pembeli (kebal terhadap `.trim()` dan pemenggalan spasi), ruang karakter diperluas ke **94 printable ASCII non-spasi** (kode `33 '!'` sampai `126 '~'`):

```text
idx(ch) = ch.charCodeAt(0) - 33,    chr(i) = String.fromCharCode(safeMod(i, 94) + 33)
```

Spasi (`%20`), `%` (`%25`), baris baru (`%0A`), dan karakter Unicode/emoji di luar rentang `33–126` disandikan terlebih dahulu melalui `encodeAsciiSafe()` berbasis UTF-8 *percent-encoding* sehingga payload JSON produk selalu padat tanpa spasi dan 100% *lossless* saat dikembalikan lewat `decodeAsciiSafe()`.

Setiap kode `DYN::` terdiri dari tiga bagian berurutan (`encSalt + encHeader + encBody`):

1. **Salt Header (`encSalt`, 4 karakter):**
   Empat karakter acak `S_0..S_3` dari ASCII-94 dienkripsi dengan `masterKey` (panjang `L`, min. 3 karakter ASCII `33–126`):
   ```text
   encSalt[j]   = chr((idx(S_j) + idx(masterKey[j % L])) mod 94),   j = 0..3
   effectiveKey = masterKey + salt   (panjang m = L + 4)
   R0           = (idx(S_0) + idx(S_1) + idx(S_2) + idx(S_3)) mod 94
   ```

2. **Key-Check Header (`encHeader`, 4 karakter dari `"AUTH"`):**
   Menggunakan fungsi bobot posisi `computeKeyFold` terhadap seluruh panjang dan karakter `masterKey`:
   ```text
   keyFold(j)   = (L * (j + 1) + sum_{k=0..L-1}((idx(masterKey[k]) + 1) * (k + j + 1))) mod 94
   encHeader[j] = chr((idx("AUTH"[j]) + idx(effectiveKey[j % m]) + R0 + keyFold(j)) mod 94)
   ```
   Perubahan satu huruf di posisi awal, tengah, maupun akhir `masterKey` (atau perubahan panjang kunci) langsung menggagalkan pemulihan string `"AUTH"` dan mengembalikan status **`INVALID_KEY`**.

3. **Encrypted JSON Body (`encBody`, Rolling Autokey dengan Koefisien `4 * R`):**
   Payload JSON `{"p":..., "c":..., "sn":..., "b":..., "pr":..., "ts":..., "tag":"VERIFIED"}` dienkripsi menggunakan status gulir `R`:
   ```text
   Enkripsi:
     C_i    = (P_i + K_i + R) mod 94
     R_next = (4 * R + P_i + i + 1) mod 94

   Dekripsi:
     P_i    = safeMod(C_i - K_i - R, 94)
     R_next = (4 * R + P_i + i + 1) mod 94
   ```
   **Bukti Matematis Anti Self-Cancellation pada mod 94:**
   Jika dilakukan mutasi sebesar `delta` pada karakter `C_i`, nilai `P_i` dan `R_{i+1}` berubah `+delta`, sedangkan `P_{i+1}` berubah `-delta`. Akibatnya perubahan pada state berikutnya adalah `4 * (+delta) + (-delta) = 3 * delta`, sehingga galat merambat ke seluruh karakter tersisa sebagai deret `3^k * delta mod 94`. Karena `94 = 2 * 47` dan `gcd(3, 94) = 1`, `3` memiliki invers modulo 94 sehingga tidak ada satu pun nilai `delta` dalam `[1..93]`—termasuk titik tengah `delta = 47` yang terus menghasilkan `+/- 47 mod 94`—yang dapat membatalkan dirinya sendiri. Akibatnya `"tag":"VERIFIED"` dan struktur JSON pasti rusak dan memicu **`TAMPERED_CODE`**.

4. **Anti-Cloning Persisten:**
   Setelah header `"AUTH"` dan JSON `"VERIFIED"` lolos, `IntegrityGuard` memeriksa token `salt + ":" + ts` pada `Map` klaim yang disimpan persisten di `localStorage`. Klaim kedua atas kode yang sama otomatis ditolak dengan status **`CLONED_CODE`** beserta waktu klaim pertamanya. Mode klasik (`CSR::` dan `VIG::`) tetap menghasilkan `AUTHENTIC` disertai catatan edukatif bahwa mode klasik tidak memiliki proteksi *anti-cloning* dan *anti-tampering*.

---

## 4. Karakteristik Sistem sebagai Aplikasi Fungsional Utuh

1. **Kontrol Akses Berbasis Peran:** Sesi login (`ADMIN_PABRIK` dan `PEMBELI`) bertahan saat halaman dimuat ulang via `sessionStorage` dan membatasi hak pembuatan produk serta mutasi storage hanya kepada peran Admin.
2. **Siklus Hidup Data End-to-End:** Data produk mengalir nyata dari pencetakan kode oleh pabrik, tersimpan di katalog `localStorage`, diverifikasi oleh pembeli, hingga status katalog berubah otomatis dari `BELUM DIKLAIM` menjadi `SUDAH DIKLAIM`.
3. **Cadangan & Pemulihan Defensif:** Seluruh operasi `JSON.parse()` serta akses `localStorage` dan `sessionStorage` dilindungi blok `try-catch`, dilengkapi fitur Export/Import JSON dan pemulihan otomatis apabila data storage rusak.
4. **Telemetri Kriptanalisis Langsung:** Seluruh metrik frekuensi karakter, Shannon Entropy, Avalanche %, durasi Brute Force (ms), dan detektor Format Leakage dihitung secara riil dari kode produk yang tersimpan di registry.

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
│   └── LAPORAN_VERISEAL.md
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

### Penerapan Clean Code & Anti-XSS
- **Isolasi Zero-DOM:** Modul di `src/crypto/` dan `src/security/` terverifikasi 0% memakai `document`, `window`, `localStorage`, atau `sessionStorage`.
- **Kontrak DOM Terpusat:** Seluruh pengikatan elemen antarmuka menggunakan atribut `[data-js="..."]` melalui `src/ui/domContract.js`.
- **Anti-XSS Mutlak:** Seluruh data dinamis di `src/ui/renderer.js` dan `src/main.js` dirender menggunakan `textContent` dan `replaceChildren()`, tanpa penggunaan `innerHTML`.

---

## 6. Matriks Hasil Pengujian Aktual (Node.js & Chrome DevTools)

Pengujian dijalankan pada dua tingkat: uji otomatis modul ES6 melalui Node.js serta pengujian antarmuka langsung pada Google Chrome (`1440x900`, `0` console error, `0` console warning, `0` horizontal overflow).

| ID Uji | Skenario Pengujian | Hasil Aktual Terverifikasi | Status |
| :--- | :--- | :--- | :--- |
| SYS-01 | Login salah ditolak halus; login Admin/Pembeli membuka view peran; sesi bertahan saat `F5`; aksi Admin ditolak jika bukan `ADMIN_PABRIK` | Di Chrome, login salah menampilkan error; sesi Admin dan Pembeli bertahan pasca-`F5` di `sessionStorage`; di Node.js `assertAdminRole` menolak sesi `PEMBELI`. | Lulus |
| SYS-02 | Kode `DYN::` bebas spasi (`33–126`) dan tetap berhasil didekripsi meski ditempel dengan spasi berlebih di awal/akhir | Kode `DYN::` 190 karakter di Chrome memiliki 0 spasi; menempel kode dengan 3 spasi di awal/akhir pada Portal Pembeli tetap menghasilkan `AUTHENTIC`. | Lulus |
| SYS-03 | Round-trip campuran & non-ASCII (`Tas Hermès #01 — Rp150.000.000 🔒`) | Nama, simbol mata uang, aksen `è`, dan emoji pulih 100% identik pada Kartu Sertifikat Pembeli di Chrome serta di Node.js. | Lulus |
| SYS-04 | Validasi form kosong dan aturan kunci per mode (Caesar bukan kelipatan 26, Vigenere A–Z, Dynamic-Sub min. 3 kar non-spasi) | Di Chrome input kunci `AB C` ditolak langsung (`Brand Master Key tidak boleh mengandung spasi`); seluruh aturan form & mode lulus di Node.js. | Lulus |
| SYS-05 | Kunci brand dari Admin tersinkron ke Portal Pembeli; kode tanpa prefix valid memicu `INVALID_FORMAT` | Kunci `VSEAL-MASTER-2026` otomatis dipakai Portal Pembeli; kode tanpa prefix memicu status `INVALID_FORMAT` tanpa error console. | Lulus |
| SYS-06 | Anti-XSS pada input Nama Produk Admin dan kotak verifikasi Pembeli (`<script>alert('XSS')</script>`) | Di Chrome tidak ada dialog script yang berjalan; seluruh tag tampil sebagai teks mentah biasa lewat `textContent`. | Lulus |
| SYS-07 | Status klaim dan token anti-kloning bertahan setelah `F5` & ganti akun; pemulihan aman pada `localStorage` dan Import JSON korup | Di Chrome status katalog berubah menjadi `SUDAH DIKLAIM` dan token bertahan pasca-`F5`; pemulihan JSON korup via `try-catch` terverifikasi di Node.js. | Lulus |
| SEC-01 | Auto Brute Force 26 shift pada kode `CSR::` (< 5 ms) dan penyorotan kandidat terbaca | Di Chrome selesai dalam `0.90 ms` (`0.757 ms` di Node.js) dengan kandidat `Shift +3` (`Skor 547.65 [Terbaik]`) memulihkan JSON produk. | Lulus |
| SEC-02 | Generate 5x Batch membandingkan Format Leakage, frekuensi, dan Shannon Entropy (`CSR::` vs `DYN::`) | Di Chrome: `caesar` mencatat entropi `4.590 bit/karakter` disertai alert *Format Leakage* angka & pembatas JSON; `dynamic-sub` mencapai `6.505 bit/karakter` dengan 0 kebocoran format. | Lulus |
| SEC-03 | Mutasi 1 karakter pada bagian `encBody` (termasuk pergeseran `delta = 47`) pada mode `mod 94` | Di Chrome `btn-lab-tamper-47` memicu `TAMPERED_CODE`; di Node.js uji menyeluruh pada seluruh 175 indeks `encBody` untuk `delta = +1` dan `delta = 47` (350 mutasi) 100% memicu `TAMPERED_CODE`. | Lulus |
| SEC-04 | Pengubahan 1 huruf pada kunci verifier (awal, tengah, akhir, atau panjang kunci) | Di Chrome mengganti kunci menjadi `VSEAL-MASTER-2027` memicu `INVALID_KEY`; seluruh posisi kunci teruji di Node.js via `computeKeyFold`. | Lulus |
| SEC-05 | Verifikasi ulang kode `DYN::` yang sudah pernah diklaim (`CLONED_CODE`) | Verifikasi kedua di Chrome (sebelum dan sesudah `F5`) langsung menampilkan `CLONED_CODE` dengan mempertahankan `Waktu Klaim Pertama`. | Lulus |
| SEC-06 | Pengukuran persentase Avalanche pada dua kode `DYN::` berurutan | Di Chrome tercatat `100.0% (188/188 kar)` pada generator batch (dan `99.5%` di Node.js), melampaui ambang >85%. | Lulus |

---

## 7. Panduan Pembagian Presentasi Tim (2 Logika + 1 Live Demo)

1. **Presenter 1 — Arsitektur Kriptografi (`src/crypto/`):**
   - Menjelaskan perpindahan ruang karakter dari `mod 26` (`CSR::`, `VIG::`) ke ASCII-94 non-spasi (`DYN::`), fungsi `encodeAsciiSafe`, struktur 3 bagian (`encSalt` + `"AUTH"` + `encBody`), peran `computeKeyFold`, serta pembuktian anti *self-cancellation* `4 * R` ($3^k \bmod 94$).
2. **Presenter 2 — Keamanan, Kriptanalisis & State (`src/security/`, `src/core/`):**
   - Menjelaskan cara kerja detektor Format Leakage, rumus Shannon Entropy, Avalanche %, Brute Force Caesar 26 shift, serta alur `IntegrityGuard` dalam membedakan `AUTHENTIC`, `CLONED_CODE`, `TAMPERED_CODE`, `INVALID_KEY`, dan `INVALID_FORMAT` secara persisten.
3. **Presenter 3 — Eksekutor Live Demo (`index.html`, `src/ui/`):**
   - Memandu alur demo langsung di browser: Login Admin -> Preset Produk & Generate `DYN::` -> Generate 5x Batch `caesar` & `dynamic-sub` -> Uji Tab 3 (Brute Force `Shift +3`, perbandingan entropi, dan Mutasi $\delta = 47$) -> Ganti akun ke Pembeli (`AUTHENTIC` -> `CLONED_CODE` -> `F5` tetap `CLONED_CODE` -> `INVALID_KEY`).

---

## 8. Kesimpulan & Tujuan yang Tercapai

VeriSeal berhasil merealisasikan aplikasi web verifikasi keaslian barang mewah berbasis 100% substitusi modular murni tanpa fungsi hash maupun API kriptografi bawaan. Pengujian otomatis di Node.js dan eksekusi langsung di Google Chrome membuktikan bahwa seluruh skenario fungsional (`SYS-01` s.d. `SYS-07`) dan ketahanan terhadap kriptanalisis klasik serta pemalsuan kode (`SEC-01` s.d. `SEC-06`) berjalan akurat dengan nol error pada Console.

Pencapaian utama mencakup penghapusan risiko kesalahan salin-tempel melalui ASCII-94 non-spasi, pembuktian matematis serta empiris koefisien gulir `4 * R mod 94` terhadap seluruh mutasi body termasuk `delta = 47`, serta antarmuka berbasis peran yang bersih, mudah dibaca di proyektor, dan siap didemonstrasikan langsung melalui VS Code Live Server.
