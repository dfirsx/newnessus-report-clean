# New Nessus Report — Integrated Edition 3.0

Aplikasi Flask untuk mengelola hasil vulnerability assessment Nessus, mengelompokkan finding, melakukan root-cause correlation berbantuan AI, dan menghasilkan laporan HTML/DOCX berbahasa Indonesia.

## Mesin yang terintegrasi

- **Workflow utama:** Flask, SQLite, assessment/source isolation, grouping, AI narrative, correlation review, AI token analytics.
- **Rulebook Engine v7:** workbook `data/list_findings_vapt_v4.xlsx` berisi 51 template finding dan 780 aturan plugin. Matching menggunakan exact, normalized, lalu fuzzy (ambang 0,86) untuk plugin yang belum cocok. Pemetaan tidak memanggil AI.
- **Finding Consolidation v7:** konsolidasi software/versi hanya jika versi terpasang dapat dibuktikan pada plugin output. Host, port, severity, CVSS, dan CVE pendukung digabung; finding tanpa bukti versi dipertahankan.
- **DOCX Generator v7:** generator dokumen Word digunakan dengan data assessment dari aplikasi utama. HTML report tetap tersedia.
- **Nessus API enrichment:** ringkasan vulnerability diperkaya dengan detail plugin, host, port, CVE/CVSS, solution, dan plugin output hingga batas konfigurasi.

## Menjalankan aplikasi

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python app.py --host 0.0.0.0 --port 1348
```

Pertahankan `SECRET_KEY` yang stabil dan gunakan kredensial admin yang kuat. Backup `data/app.db` dan `.env` sebelum upgrade. Workbook rulebook berada di `data/list_findings_vapt_v4.xlsx`.

## Workflow

1. Upload `.nessus` atau impor scan dari Nessus API.
2. Periksa summary dan pilih finding yang akan dinilai.
3. Lihat cakupan pemetaan Rulebook pada kartu summary atau menu **Rulebook**.
4. Kelompokkan finding ke kategori assessment. Rulebook tidak menggantikan kategori workflow ini; ia menyediakan klasifikasi/narasi teknis deterministik per plugin.
5. Gunakan **Pratinjau konsolidasi v7** untuk melihat hasil penggabungan software/versi. Konsolidasi bersifat virtual dan tidak mengubah finding mentah di database.
6. Lanjutkan AI root-cause correlation dan review assessor seperti biasa.
7. Buat HTML report atau unduh DOCX.

## Rulebook

- Menu `/rulebook` menampilkan jumlah template, aturan plugin, finding yang telah dipetakan, dan plugin yang belum dipetakan.
- Tombol muat ulang membaca workbook dan memetakan ulang finding yang sudah tersimpan.
- Data rulebook disimpan sebagai cache SQLite (`rulebook_findings`, `rulebook_rules`); workbook adalah sumber import.
- Hasil mapping tersimpan pada setiap finding untuk audit: finding name, severity, CVSS v4, description, impact, recommendation, OWASP, references, software name, dan confidence.

## Konsolidasi

- Route `/summary/<source_id>/consolidation` memberikan pratinjau konsolidasi deterministik.
- Penggabungan versi membutuhkan bukti `Installed version` dalam plugin output. Jika versi tidak terbaca, finding tidak digabung dan mendapat peringatan.
- Finding mentah tidak dihapus. Baris konsolidasi merupakan representasi virtual untuk review dan DOCX.
- Anggota plugin asli dan bukti output per-host dipertahankan dalam objek konsolidasi untuk pelacakan.

## Nessus API enrichment

`NESSUS_API_ENRICH_LIMIT` mengatur jumlah maksimum detail plugin yang diminta per proses import (default `150`). Nilai yang lebih besar meningkatkan cakupan detail tetapi juga menambah jumlah request ke Nessus. Plugin yang tidak berhasil di-enrich tetap disimpan dari data ringkasan API.

## Laporan DOCX

- Endpoint unduhan: `/download-docx/<source_id>`.
- DOCX memuat ringkasan Infrastruktur/Aplikasi Web, severity, detail rulebook, bukti Nessus, dan korelasi yang disetujui assessor.
- Severity dan label laporan ditampilkan dalam Bahasa Indonesia; nama plugin, CVE, CVSS, OWASP, URL, dan bukti mentah Nessus dipertahankan.

## Pengujian

```bash
python -m py_compile app.py lib/*.py lib/integrated_v7/*.py
python -m unittest discover -s tests -v
```

Pengujian otomatis mencakup parser, schema, token analytics, import rulebook, matching plugin, konsolidasi non-destruktif, dan format token. Uji integrasi penuh dengan Nessus API dan gateway AI membutuhkan instance serta kredensial lingkungan pengguna.


## Preservasi temuan software (semua produk)

Konsolidasi versi kini bersifat non-destruktif untuk seluruh produk software yang dikenali Rulebook. Setiap Plugin ID tetap menjadi finding individual; kelompok produk/versi hanya dipakai untuk mengaitkan rekomendasi perbaikan. Severity Nessus, host, port, CVE, dan evidence asli tidak diganti oleh synthetic finding. Lihat `ALL_SOFTWARE_FINDING_PRESERVATION_FIX.md`.
