# VeriSeal — Sistem Verifikasi Keaslian Barang Mewah Berbasis Pure Substitution Cipher

**VeriSeal** adalah aplikasi web mandiri untuk pendaftaran tag keaslian produk mewah (*Admin Pabrik*) dan verifikasi keaslian serta deteksi kloning (*Portal Pembeli*). Seluruh mesin kriptografi diimplementasikan dengan **100% substitusi modular murni** (tanpa `SHA-256`, `MD5`, `HMAC`, maupun `crypto.subtle`) menggunakan HTML5, Vanilla CSS, dan ES6 Modules tanpa proses *build*.

---

## 1. Akun Demo & Cara Menjalankan

1. Buka folder proyek di **VS Code**.
2. Klik kanan **`index.html`** -> **Open with Live Server** (atau jalankan `python3 -m http.server 5500` di terminal).
3. Login dengan akun demo:
   - **Admin Pabrik:** username `admin`, password `admin123` (atau klik **Isi Akun Admin Pabrik**).
   - **Portal Pembeli:** username `pembeli`, password `user123` (atau klik **Isi Akun Pembeli**).

---

## 2. Struktur Direktori

```text
Projek-Keamanan-Syber/
├── index.html                        # 3 view (Login, Admin 3 Tab, Pembeli) berkontrak data-js
├── README.md                         # Panduan jalankan aplikasi, akun demo & pembagian tim
├── assets/
│   └── styles/
│       └── main.css                  # Desain Editorial Light Mode (#F6F5F2 / #FFFFFF)
├── doc/
│   └── LAPORAN_VERISEAL.md           # Laporan akademik lengkap & matriks uji
└── src/
    ├── main.js                       # Entry point & koordinasi antar-view/event
    ├── crypto/                       # PURE FUNCTIONS (0% DOM/window/storage)
    │   ├── charset.js                # Tabel 94 printable ASCII non-spasi (33–126)
    │   ├── caesar.js                 # Pembanding 1: Caesar Cipher (A-Z, mod 26, case-preserving)
    │   ├── vigenere.js               # Pembanding 2: Vigenere Cipher (A-Z, mod 26, case-preserving)
    │   ├── dynamicSub.js             # Algoritma Utama: Dynamic Salted Autokey (mod 94, 4 * R)
    │   └── cipherFactory.js          # Prefix CSR:: / VIG:: / DYN::, validasi kunci & parser
    ├── security/                     # PURE LOGIC KRIPTANALISIS & PENJAGA INTEGRITAS (0% DOM)
    │   ├── frequencyAnalyzer.js      # Frekuensi karakter, Shannon Entropy, Avalanche & Format Leak
    │   ├── bruteForceSim.js          # Simulasi Brute Force 26 shift Caesar + durasi ms
    │   └── integrityGuard.js         # Status AUTHENTIC, CLONED_CODE, TAMPERED_CODE, INVALID_KEY
    ├── core/                         # LAYANAN APLIKASI & ADAPTER STORAGE
    │   ├── authService.js            # Autentikasi dummy, sessionStorage & guard ADMIN_PABRIK
    │   ├── productService.js         # Validasi produk, preset mewah, 5x batch & status klaim
    │   └── storageAdapter.js         # Persistensi localStorage, Export/Import JSON & recovery
    └── ui/                           # LAPISAN DOM & ANTI-XSS
        ├── domContract.js            # Daftar terpusat atribut data-js="..."
        └── renderer.js               # Render kartu, tabel, grafik & sertifikat via textContent
```

---

## 3. Ringkasan Algoritma Utama (`DYN::`, mod 94)

- **Ruang Karakter:** 94 printable ASCII non-spasi (`33 '!'` sampai `126 '~'`), bebas spasi agar kebal `.trim()` saat *copy-paste*.
- **Struktur 3 Bagian:** `DYN::` + `encSalt` (4 kar) + `encHeader` (`"AUTH"`, 4 kar dengan `computeKeyFold`) + `encBody` (JSON produk `tag: "VERIFIED"`).
- **Status Gulir Anti *Self-Cancellation*:**
  - Enkripsi: `C_i = (P_i + K_i + R) mod 94`, `R_next = (4 * R + P_i + i + 1) mod 94`
  - Dekripsi: `P_i = safeMod(C_i - K_i - R, 94)`, `R_next = (4 * R + P_i + i + 1) mod 94`
  - Karena $94 = 2 \times 47$, koefisien `4 * R` menghasilkan perambatan galat $3^k \bmod 94$ dengan $\gcd(3, 94) = 1$ sehingga mutasi $\delta \in [1..93]$ (termasuk titik tengah $\delta = 47$) pasti memicu `TAMPERED_CODE`.

---

## 4. Pembagian Presentasi Tim (3 Orang)

| Peran Presentasi | Fokus Materi | Bagian yang Dijelaskan |
| :--- | :--- | :--- |
| **Anggota 1 (Logika Kriptografi)** | `src/crypto/*` | Evolusi Caesar/Vigenère (mod 26) ke Dynamic-Sub (mod 94 non-spasi), `encSalt`, `computeKeyFold`, dan pembuktian `4 * R` ($3^k \bmod 94$). |
| **Anggota 2 (Keamanan & Arsitektur)** | `src/security/*`, `src/core/*` | Deteksi *Format Leakage*, Shannon Entropy, Avalanche %, Brute Force Caesar, `IntegrityGuard` (`AUTHENTIC`/`CLONED_CODE`/`TAMPERED_CODE`/`INVALID_KEY`), dan isolasi 0% DOM. |
| **Anggota 3 (Eksekutor Live Demo)** | `index.html`, `src/ui/*`, Demo | Alur Login Admin -> Generate Produk/5x Batch -> Lab Uji Serangan (Brute Force & Mutasi $\delta=47$) -> Login Pembeli (`AUTHENTIC` -> `CLONED_CODE` -> `INVALID_KEY`). |
