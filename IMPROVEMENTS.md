# New Nessus Report – perbaikan kode

Perubahan pada versi ini berfokus pada integritas data lintas assessment, kualitas evidence, dan keamanan koneksi.

## Implementasi Opsi C — Hybrid Category + Root-Cause Correlation

1. **Level 1 — Category classification.** Finding tetap dimasukkan ke kategori besar melalui pemilihan manual atau rekomendasi AI yang sudah ada.
2. **Level 2 — Root-cause correlation.** Tombol *Analisis root cause & korelasi* pada setiap kategori mengirim finding yang sudah ditetapkan pada assessment/kategori itu ke AI. Prompt meminta penggabungan hanya jika ada bukti akar masalah yang sama; temuan yang sekadar berhubungan longgar harus tetap terpisah.
3. **Level 3 — Consolidation proposal.** AI mengusulkan judul sub-finding, akar masalah, deskripsi, dampak, rekomendasi, alasan korelasi, confidence, dan daftar plugin ID. Server memvalidasi setiap ID agar berasal dari assessment, kategori, dan selection yang benar; ID duplikat atau di luar daftar diabaikan.
4. **Assessor review.** Usulan disimpan sebagai `proposed` dan tidak masuk laporan sebelum assessor menekan *Setujui sebagai sub-finding*. Keputusan yang disetujui dicatat dengan status `approved`.
5. **Report.** Laporan menampilkan sub-finding yang disetujui beserta akar masalah, alasan korelasi, confidence AI, dan daftar plugin. Bukti plugin tetap disajikan dalam tabel evidence utama.

Korelasi dibatasi pada finding yang sudah masuk kategori. Sistem tidak memindahkan plugin lintas kategori dan tidak menganggap confidence AI sebagai bukti kebenaran. Assessor tetap menjadi pengambil keputusan.

## Perubahan utama

1. **Narasi dipisahkan per assessment.** Kategori (`groups`) tetap menjadi katalog template global, tetapi severity, description, impact, recommendation, OWASP, dan references sekarang disimpan pada `group_narratives` dengan kunci `(source_id, group_id)`. Narasi Assessment A tidak lagi menimpa narasi Assessment B.
2. **Query grouping dan report dibatasi ke source aktif.** Rekomendasi AI, input narasi AI, daftar assignment, dan report difilter berdasarkan `source_id`.
3. **Validasi assignment dan selection.** ID finding yang dikirim melalui form diverifikasi agar benar-benar milik source aktif; assignment hanya menerima finding yang dipilih.
4. **Evidence Nessus disimpan lebih lengkap.** Database menyimpan plugin family, risk factor, CVE, references, dan plugin output. Informasi teknis ini ikut dikirim sebagai konteks ke AI dan sebagian ditampilkan di laporan.
5. **Verifikasi TLS Nessus diaktifkan secara default.** Untuk server Nessus internal dengan sertifikat self-signed, set `NESSUS_VERIFY_TLS=false` pada `.env` setelah memahami risikonya.
6. **Penanganan AI lebih aman.** API key kosong atau placeholder tidak dianggap sebagai konfigurasi valid; error internal dicatat di log dan pesan yang dikirim ke browser tidak membocorkan detail exception.
7. **Logout menggunakan POST** dan query database tambahan diberi indeks untuk membantu performa.
8. **Migrasi SQLite otomatis.** Kolom evidence tambahan dan tabel narasi per assessment dibuat saat aplikasi berjalan, tanpa menghapus data lama. Narasi global versi lama otomatis disalin jika database hanya memiliki satu assessment; jika ada beberapa assessment, narasi lama dibiarkan di tabel lama karena tidak aman menebak pemilik assessment-nya.

## Cara menjalankan

```bash
pip install -r requirements.txt
python app.py --host 0.0.0.0 --port 1348
```

Pastikan `.env` memiliki `SECRET_KEY` yang stabil dan kredensial admin yang kuat. Backup `data/app.db` sebelum upgrade. Jika database lama memiliki beberapa assessment, tinjau kembali narasi yang sebelumnya tersimpan secara global pada tabel `groups` dan salin manual ke assessment yang benar jika masih diperlukan. Bila memakai sertifikat Nessus yang ditandatangani CA internal, pasang CA tersebut pada trust store sistem; hindari mematikan verifikasi TLS kecuali benar-benar diperlukan.

## Pengujian

Tes parser dan schema berbasis `unittest` tersedia di folder `tests`:

```bash
python -m unittest discover -s tests -v
```

Pemeriksaan sintaks Python (`py_compile`), parser Nessus, dan eksekusi schema SQLite telah dijalankan. Tes integrasi Flask belum dijalankan pada lingkungan kerja ini karena dependensi Flask belum terpasang.

## Catatan implementasi Opsi C

- Analisis root cause berjalan per kategori dan dibatasi hingga 180 finding per permintaan AI; kategori lebih besar perlu diproses bertahap pada iterasi berikutnya.
- Hasil korelasi merupakan usulan AI, bukan penetapan otomatis. Laporan hanya memasukkan korelasi yang disetujui assessor.
- Endpoint AI memerlukan konfigurasi gateway yang valid di `.env`; pengujian ini tidak menghubungi gateway eksternal.

## Catatan yang masih perlu dikerjakan

- Tambahkan perlindungan CSRF menyeluruh pada semua form dan request JavaScript.
- Pindahkan konfigurasi narasi ke model assessment sepenuhnya dan tambahkan foreign key dengan migrasi data terkontrol.
- Lengkapi detail finding pada jalur API Nessus agar setara dengan parser XML (host, port, plugin output, CVE, CVSS, solution).
- Tambahkan pengujian integrasi untuk alur upload → selection → grouping → AI → report.
- Pertimbangkan pemisahan modul `app.py` menjadi blueprint, service, repository, dan template terpisah.


## Bahasa laporan

- Label dan struktur laporan HTML menggunakan Bahasa Indonesia.
- Tingkat keparahan ditampilkan sebagai Kritis, Tinggi, Sedang, Rendah, atau Informasi.
- Prompt AI untuk narasi kategori dan korelasi akar masalah mewajibkan Bahasa Indonesia profesional.
- Nama plugin, ID plugin, CVE, CVSS, OWASP, URL referensi, dan bukti mentah Nessus dipertahankan apa adanya agar fakta teknis tidak berubah.
- Bukti teknis asli diberi label bahwa kontennya tidak diterjemahkan.


## Dashboard penggunaan AI dan token

- Buka menu **Penggunaan AI** atau `/ai-usage` setelah login.
- Dashboard menampilkan total request, token input/output, token per proses, per assessment, tren harian, konsumsi kumulatif per laporan, dan 100 request terbaru.
- Data dapat difilter berdasarkan tanggal dan assessment, lalu diekspor ke CSV.
- Tabel `ai_tokens` dimigrasikan otomatis untuk menyimpan nama model, tarif input/output per 1 juta token, dan estimasi biaya USD pada saat request.
- Estimasi biaya hanya aktif jika `AI_INPUT_USD_PER_1M` dan `AI_OUTPUT_USD_PER_1M` di `.env` diisi sesuai tarif aktual model/provider. Nilai default 0 agar aplikasi tidak menampilkan estimasi biaya yang menyesatkan.
- Riwayat lama tetap dapat dihitung tokennya, tetapi model/tarif historis yang tidak pernah direkam tidak dapat dipulihkan.
- Generate HTML report tidak memanggil AI. Saat laporan dibuat, aplikasi menyimpan snapshot kumulatif token AI yang telah dipakai untuk menyiapkan assessment tersebut. Snapshot ini ditampilkan per laporan; membuat ulang laporan tanpa permintaan AI baru tidak menambah token.

## Format angka token pada dashboard

Kartu ringkasan dashboard Penggunaan AI menampilkan angka token ringkas: nilai di bawah 1.000 tetap angka penuh, ribuan memakai akhiran `K`, dan jutaan memakai `M` (maksimal dua angka desimal). Angka lengkap tetap dipertahankan pada tabel riwayat dan tabel audit. Arahkan kursor ke angka pada kartu ringkasan untuk melihat jumlah token lengkap.

## Integrasi Nessus Report v7 — Integrated Edition 3.0

- Mengintegrasikan Rulebook Engine v7 dan workbook `list_findings_vapt_v4.xlsx` (51 template finding, 780 aturan plugin).
- Matching rulebook berjalan deterministik (exact, normalized, fuzzy fallback) dan menyimpan narasi Bahasa Indonesia, severity, CVSS v4, OWASP, referensi, software, serta confidence pada record finding.
- Menambahkan halaman `/rulebook` untuk cakupan mapping dan plugin yang belum terpetakan; `/rulebook/reload` memuat ulang workbook dan memetakan ulang data yang tersimpan.
- Mengintegrasikan konsolidasi software/versi v7 sebagai pratinjau non-destruktif di `/summary/<source_id>/consolidation`. Temuan yang tidak memiliki bukti versi terpasang tetap dipertahankan.
- Mengintegrasikan DOCX Generator v7 di `/download-docx/<source_id>`, memakai finding terpilih, pemetaan rulebook, konsolidasi, dan korelasi AI yang disetujui assessor.
- Memperluas parser XML untuk menyimpan plugin output per host; HTML dan DOCX menampilkan evidence asli tanpa menerjemahkannya.
- Menambahkan enrichment Nessus API untuk detail plugin, CVE/CVSS, solution, host, port, dan output, dengan batas request `NESSUS_API_ENRICH_LIMIT` (default 150).
- Menjaga raw findings sebagai data sumber yang tidak diubah oleh consolidation. Konsolidasi adalah representasi laporan/preview.
- Menambahkan dependensi `openpyxl` dan `python-docx`.

### Catatan integrasi

- Flask tetap menjadi backend utama. FastAPI v7 tidak disalin sebagai server kedua; modul rulebook, klasifikasi, summary/consolidation, dan DOCX dipindahkan sebagai library dan diarahkan ke database SQLite aplikasi utama.
- Kategori workflow New Nessus Report (8 kategori) tetap dipertahankan. Klasifikasi rulebook v7 adalah lapisan tambahan per-plugin, bukan pengganti kategori assessor.
- Rulebook matching tidak menggunakan AI. AI tetap opsional untuk rekomendasi kategori, root-cause correlation, dan penyempurnaan narasi.
- DOCX memuat narasi rulebook dan correlation yang disetujui; HTML report tetap tersedia dengan kolom mapping dan detail rulebook.
- Pengujian end-to-end Flask dan Nessus API masih memerlukan dependensi Flask terpasang serta server Nessus/gateway AI yang dapat diakses.
