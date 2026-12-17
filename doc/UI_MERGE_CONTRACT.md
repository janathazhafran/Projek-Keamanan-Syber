# Kontrak Merge UI — VeriSeal (Khusus Atribut & Gaya Baru)

Dokumen ini mencatat integrasi elemen baru dari pembaruan *Closed-Loop Workflow* VeriSeal ke dalam UI Porcelain Claymorphism (`6a88b8e`). Seluruh 44 atribut `data-js` inti tetap utuh, sedangkan **14 atribut `data-js` baru** di bawah ini diproses secara *null-safe* oleh `src/ui/domContract.js`, `src/ui/renderer.js`, dan `src/main.js`.

---

## 1. Daftar Eksklusif 14 Atribut `data-js` Baru

### A. Dasbor Admin — Tab 2 (`Katalog & Status Klaim`)
1. `data-js="stat-total-products"` — Angka total produk terdaftar.
2. `data-js="stat-claimed-products"` — Angka total produk sudah diklaim.
3. `data-js="stat-revoked-products"` — Angka total tag berstatus dicabut (*revoked*).
4. `data-js="stat-total-incidents"` — Angka total insiden pemalsuan tercatat.
5. `data-js="catalog-search-input"` — Input pencarian nama produk / nomor seri / batch.
6. `data-js="catalog-category-filter"` — Select filter kategori (`ALL`, `Sepatu`, `Tas`, `Jam Tangan`, `Aksesori`).
7. `data-js="incident-log-list"` — Kontainer daftar Log Insiden Pemalsuan & Laporan Penjual.

*(Tab 3 `[data-js="tab-btn-lab"]` dinamai `Audit Keamanan Cipher (Internal QA)` tanpa mengubah nilai `data-js`.)*

### B. Portal Pembeli (`view-buyer`)
8. `data-js="btn-print-certificate"` — Tombol cetak sertifikat (otomatis tampil hanya saat status `AUTHENTIC`).
9. `data-js="seller-report-box"` — Kontainer form laporan penjual (otomatis tampil hanya saat `CLONED_CODE`, `TAMPERED_CODE`, `INVALID_KEY`, atau `REVOKED_CODE`).
10. `data-js="seller-store-input"` — Input nama toko / marketplace penjual.
11. `data-js="seller-note-input"` — Input catatan pembelian.
12. `data-js="btn-submit-seller-report"` — Tombol kirim laporan penjual.
13. `data-js="seller-report-feedback"` — Teks umpan balik sukses/error laporan penjual.
14. `data-js="buyer-collection-list"` — Kontainer daftar "Koleksi Barang Asli Saya".

*(Tombol aksi baris katalog `data-revoke-id="..."` dan `<details class="lifecycle-details">` dirender dinamis oleh `src/ui/renderer.js`.)*

---

## 2. Aturan CSS `@media print` (`assets/styles/main.css`)

```css
@media print {
  body.app-body {
    background: #ffffff;
    background-image: none;
    color: #000000;
  }

  .no-print {
    display: none !important;
  }

  .app-main {
    padding: 0;
  }

  .buyer-container {
    max-width: 100%;
  }

  .certificate-card,
  .cert-fields-grid {
    background: #ffffff;
    box-shadow: none;
    border: 2px solid #000000;
    color: #000000;
  }

  .status-badge {
    box-shadow: none;
    border: 1px solid #000000;
    background: #ffffff;
    color: #000000;
  }
}
```
