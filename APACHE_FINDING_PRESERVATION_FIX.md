# Apache Finding Preservation Fix

## Perubahan

1. Apache HTTP Server yang memiliki bukti versi terpasang tidak lagi diganti menjadi satu synthetic finding `CONSOL-APACHE-*`.
2. Setiap Plugin ID Apache tetap menjadi baris finding tersendiri, dengan severity, host, port, CVE, dan evidence masing-masing.
3. Pengelompokan Apache hanya menjadi metadata/catatan rekomendasi bersama (`_consolidation_group`), bukan penghapusan atau penggabungan bukti.
4. Pembacaan versi terpasang dan versi perbaikan kini memeriksa `output` serta `outputs`/`output_by_host` per host.
5. Pada DOCX, severity utama tetap memakai severity asli Nessus. Severity dari Rulebook, jika berbeda, ditampilkan sebagai informasi referensi terpisah.
6. Halaman pratinjau konsolidasi menampilkan jumlah plugin Apache yang dipertahankan individual.

## Mengapa perubahan ini diperlukan

Versi sebelumnya dapat menggabungkan beberapa plugin Apache yang memiliki versi terpasang sama menjadi satu synthetic finding. Walaupun daftar anggota internal disimpan, ringkasan dan tabel temuan dapat menampilkan satu baris generik sehingga Plugin ID Apache individual tampak hilang. Perubahan ini mempertahankan semua plugin Apache secara eksplisit.

## Pengujian

- Python compile check: lulus.
- Unit tests: 16/16 lulus.
- Regression tests mencakup beberapa plugin Apache dengan versi terpasang sama, severity berbeda, serta evidence yang hanya tersedia pada map output per-host.

## Catatan

Perubahan ini tidak mengubah data finding mentah di database. Untuk laporan baru, jalankan kembali proses generate setelah memperbarui source. Laporan HTML/DOCX yang sudah tersimpan sebelumnya tidak berubah otomatis.
