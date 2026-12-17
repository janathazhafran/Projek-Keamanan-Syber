# VeriSeal — Sistem Verifikasi Keaslian Barang Mewah Berbasis Pure Substitution Cipher

**VeriSeal** adalah aplikasi web mandiri untuk pendaftaran tag keaslian produk mewah (*Admin Pabrik*), manajemen status klaim/penarikan tag (`REVOKED_CODE`), pencatatan insiden pemalsuan & laporan penjual, serta verifikasi keaslian dan koleksi barang asli (*Portal Pembeli*). Seluruh mesin kriptografi berjalan dengan **100% substitusi modular murni** (tanpa `SHA-256`, `MD5`, `HMAC`, maupun `crypto.subtle`) memakai HTML5, Vanilla CSS, dan ES6 Modules tanpa proses *build*.

---

## 1. Akun Demo, Pre-Seeding & Cara Menjalankan

1. Buka folder proyek di **VS Code**.
2. Klik kanan **`index.html`** -> **Open with Live Server** (atau jalankan `python3 -m http.server 5500` di terminal).
3. Login dengan akun demo:
   - **Admin Pabrik:** `admin` / `admin123` (atau klik **Isi Akun Admin Pabrik**).
   - **Portal Pembeli:** `pembeli` / `user123` (atau klik **Isi Akun Pembeli**).
4. **Smart Pre-Seeding:** Pada kunjungan pertama atau setelah klik **Reset Data**, sistem otomatis mengisi 3 produk contoh terenkripsi `DYN::` yang siap langsung didemokan:
   - `Air Jordan 1 Retro High` (`AJ1-SEED-001`) -> `BELUM DIKLAIM` (untuk demo `AUTHENTIC`).
   - `Hermès Birkin 30` (`HRM-SEED-030`) -> `SUDAH DIKLAIM` (untuk demo `CLONED_CODE` & sudah masuk koleksi Pembeli).
   - `Rolex Submariner Date` (`RLX-SEED-409`) -> `DICABUT (REVOKED)` (untuk demo `REVOKED_CODE`).

---

## 2. Struktur Direktori Final

```text
Projek-Keamanan-Syber/
├── index.html                        # 3 view (Login, Admin 3 Tab, Pembeli) berkontrak data-js
├── README.md                         # Dokumentasi proyek, akun demo & pembagian presentasi
├── assets/
│   └── styles/
│       └── main.css                  # Desain Light Editorial + aturan @media print sertifikat
├── doc/
│   ├── LAPORAN_VERISEAL.md           # Laporan akademik lengkap (Markdown standar)
│   ├── LAPORAN_VERISEAL.docx         # Ekspor laporan siap cetak untuk Microsoft Word
│   └── UI_MERGE_CONTRACT.md          # Daftar 14 data-js baru & CSS print untuk merge tim UI
└── src/
    ├── main.js                       # Entry point & koordinasi antar-view (null-safe addendum)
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
    │   ├── productService.js         # Pre-seed, Revoke, Lifecycle, Log Insiden, Koleksi & Filter
    │   └── storageAdapter.js         # Persistensi localStorage, Export/Import JSON & recovery
    └── ui/                           # LAPISAN DOM & ANTI-XSS (null-safe)
        ├── domContract.js            # Kontrak inti + kontrak addendum null-safe
        └── renderer.js               # Render kartu, tabel, insiden, koleksi & grafik via textContent
```

---

## 3. Ringkasan Algoritma Utama (`DYN::`, mod 94)

- **Ruang Karakter:** 94 printable ASCII non-spasi (`33 '!'` sampai `126 '~'`), bebas spasi agar kebal `.trim()` saat *copy-paste*.
- **Struktur 3 Bagian:** `DYN::` + `encSalt` (4 kar) + `encHeader` (`"AUTH"`, 4 kar dengan `computeKeyFold`) + `encBody` (JSON produk `tag: "VERIFIED"`).
- **Status Gulir Anti *Self-Cancellation*:**
  - Enkripsi: `C_i = (P_i + K_i + R) mod 94`, `R_next = (4 * R + P_i + i + 1) mod 94`
  - Dekripsi: `P_i = safeMod(C_i - K_i - R, 94)`, `R_next = (4 * R + P_i + i + 1) mod 94`
  - Karena $94 = 2 \times 47$, koefisien `4 * R` menghasilkan perambatan galat $3^k \bmod 94$ ($\gcd(3, 94) = 1$) sehingga setiap mutasi $\delta \in [1..93]$ (termasuk $\delta = 47$) pasti memicu `TAMPERED_CODE`.

---

## 4. Pembagian Presentasi Tim (3 Orang)

| Peran Presentasi | Fokus Materi | Bagian yang Dijelaskan |
| :--- | :--- | :--- |
| **Anggota 1 (Logika Kriptografi)** | `src/crypto/*` | Evolusi `mod 26` ke `mod 94` non-spasi, `encSalt`, `computeKeyFold`, dan pembuktian `4 * R` ($3^k \bmod 94$). |
| **Anggota 2 (Keamanan & Layanan Core)** | `src/security/*`, `src/core/*` | Deteksi *Format Leakage*, Entropi, Avalanche, Brute Force, `IntegrityGuard`, *Revoke*, *Lifecycle*, Log Insiden & Koleksi Pembeli. |
| **Anggota 3 (Eksekutor Live Demo)** | `index.html`, `src/ui/*`, Demo | Demo Pre-Seed (Jordan `AUTHENTIC`, Hermes `CLONED_CODE`, Rolex `REVOKED_CODE`), Laporan Penjual -> Admin, Audit QA Cipher, dan Cetak Sertifikat. |
