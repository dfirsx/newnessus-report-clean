# Perbaikan preservasi seluruh temuan software

## Perubahan

- Semua temuan software yang dikenali melalui `software_name` Rulebook kini dipertahankan per Plugin ID.
- Produk yang tidak memiliki mapping Rulebook tetap dapat dikenali dari pola plugin yang memuat ekspresi versi rentan (`< versi`) dan evidence versi terpasang.
- Konsolidasi hanya menambahkan metadata kelompok produk/versi dan catatan rekomendasi bersama.
- Tidak ada synthetic finding `CONSOL-*` yang menggantikan plugin asli.
- Severity Nessus, host, port, CVE, dan evidence asli tiap plugin tetap melekat pada finding masing-masing.
- Temuan yang tidak memiliki bukti versi terpasang tetap dipertahankan secara individual dan diberi peringatan.
- Pratinjau konsolidasi menampilkan jumlah plugin software yang dipertahankan individual.

## Cakupan produk

Selain Apache HTTP Server, Apache Tomcat, PHP, dan OpenSSL, pemetaan `software_name` dari Rulebook juga memungkinkan perlakuan yang sama untuk produk lain yang tercantum pada workbook, misalnya VMware ESXi, Jenkins, Microsoft Windows, Grafana, IBM DB2, OpenSSH, Apache ActiveMQ, phpMyAdmin, Nginx, Oracle WebLogic, Microsoft SQL Server, MySQL, MongoDB, WordPress, dan produk lain yang mempunyai mapping.

## Prinsip data

`plugin_id` tetap menjadi identitas finding. Metadata kelompok produk/versi hanya untuk menghubungkan rekomendasi perbaikan. Pengelompokan tidak menghapus, mengganti, atau menaikkan/menurunkan severity finding sumber.

## Pengujian

Unit test mencakup Apache, PHP, OpenSSL, Apache Tomcat, VMware ESXi, Jenkins, produk tanpa mapping Rulebook, dan temuan tanpa bukti versi terpasang.
