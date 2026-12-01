# Catatan Integrasi Nessus Report v7

## Yang dipindahkan

1. `app/rulebook.py` → `lib/integrated_v7/rulebook.py`
2. `app/classify.py` → `lib/integrated_v7/classify.py`
3. `app/summary.py` → `lib/integrated_v7/summary.py` (termasuk `consolidate_findings` dan `build_summary`)
4. `app/docx_report.py` → `lib/integrated_v7/docx_report.py`
5. `data/list_findings_vapt_v4.xlsx` → `data/list_findings_vapt_v4.xlsx`

Modul menggunakan adapter `lib/integrated_v7/db.py` untuk terhubung ke database SQLite aplikasi Flask. FastAPI v7 tidak dijalankan sebagai backend kedua.

## Yang dipertahankan dari aplikasi utama

- Flask routes dan sesi login.
- Sources/assessments, selection, delapan kategori grouping, AI recommendations, root-cause correlation dan assessor approval.
- AI Usage Dashboard, format token K/M dan snapshot token per report.
- HTML report berbahasa Indonesia.

## Migrasi database

Saat startup, aplikasi membuat tabel cache rulebook dan kategori v7 jika belum ada, lalu menambahkan kolom mapping/evidence pada tabel `findings` yang sudah ada. Data lama tidak dihapus. Workbook dimuat ke SQLite bila cache rulebook belum terisi. Gunakan tombol **Muat ulang workbook rulebook** untuk refresh dan remap finding.

## Batasan yang diketahui

- DOCX menggunakan renderer v7 yang telah disambungkan ke data assessment baru; belum ada uji visual pada Microsoft Word/LibreOffice di lingkungan ini.
- API enrichment memanggil endpoint detail per plugin sampai `NESSUS_API_ENRICH_LIMIT`; hasil bergantung pada izin API dan respons Nessus.
- Consolidation hanya menggabungkan produk/versi bila `Installed version` dapat dibuktikan. Ini bukan deduplikasi umum untuk semua jenis vulnerability.
- Rulebook adalah mapping curated. Finding yang tidak cocok tetap disimpan dan tidak dipaksa masuk template.
- AI correlation dan narrative tetap membutuhkan gateway AI; rulebook mapping, summary dan consolidation dapat berjalan tanpa AI.
