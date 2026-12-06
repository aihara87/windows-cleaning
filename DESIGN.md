# Kontrak Arah Visual & Antislop: WindowsCleaner v1 (Versi A: Clean Slate Classic)

> **Design Read:** Reading this as: Windows desktop disk-cleaning utility for personal power-user & GitHub release, in a Clean Slate Classic dark-slate technical style, dial **ENERGY 1 / RHYTHM 2 / MOTION 1**.

## 1. Identitas, Palet Terverifikasi WCAG AA, & Alasan Keputusan (R-01, R-25, R-29, R-31)

| Keputusan Visual | Spesifikasi Terpilih | Alasan (1 Baris, R-31) |
|---|---|---|
| **Arah Desain** | Versi A (Clean Slate Classic) terinspirasi referensi PC Cleaner pengguna, tanpa bloat menu dan dengan pemisahan 3 zona. | Menjaga kejelasan daftar ceklis dan angka GB yang langsung bisa diputuskan dalam sekali lihat. |
| **Palet Mode Gelap (Default)** | Base `#1B222C`, Sidebar `#171E27`, Panel `#212A36`, Border `#323F51`, Teks utama `#F0F4F8` (14,5:1), Teks sekunder `#A6B4C6` (6,8:1), Aksen tombol `#0E7AE6` + `#FFFFFF` (4,6:1), Teks aksen `#63B8FF` (7,5:1). | Permukaan slate matte mengurangi silau saat inspeksi path panjang sambil memastikan seluruh teks lolos WCAG AA >= 4,5:1. |
| **Palet Mode Terang (Toggle di Pengaturan)** | Base `#F4F6F9`, Sidebar `#E8EDF4`, Panel `#FFFFFF`, Border `#CFD7E2`, Teks utama `#161C24` (16,4:1), Teks sekunder `#4D5B6B` (6,7:1), Aksen tombol `#0B6BCB` + `#FFFFFF` (5,5:1). | Memenuhi R-21 & R-34 agar pengguna tema terang Windows mendapat kontras setara tanpa merusak layout. |
| **Penanda 3 Zona (Non-Color-Only)** | `AMAN` (Hijau `#67E89E` di `#143023` + label teks), `PERSETUJUAN` (Amber `#F9C75E` di `#332510` + label teks), `DILARANG` (Merah `#F98080` di `#2B1618` + gembok/label teks). | Setiap status dibedakan lewat teks + bentuk/border + warna agar tetap terbaca oleh pengguna buta warna (C-4). |
| **Tipografi** | `Segoe UI Variable` / `Segoe UI` untuk UI, `Cascadia Mono` / `Consolas` (`tabular-nums`) khusus path file, angka ukuran byte/GB, dan perintah CLI. | Font sistem native Windows menjamin ketajaman ClearType tanpa menambah ukuran paket aplikasi. |
| **Border Radius & Elevasi** | Panel `6px`, tombol `5px`, badge `4px`; tanpa shadow besar, tanpa glassmorphism, tanpa glow. | Hierarki dibentuk oleh batas garis tipis dan perbedaan luminance permukaan, bukan efek mengambang. |
| **Identitas & Aset (R-23)** | Ikon aplikasi `Assets/app.ico` (16/24/32/48/64/256 px) dan logo top-bar berbentuk persegi membulat biru slate (`#0C70D4` gelap / `#0961B8` terang) berisi simbol drive putih dan perisai centang, terpasang di `.exe`, taskbar, titlebar, dan top-bar. | Dikonfirmasi langsung oleh pengguna agar identitas aplikasi pembersih disk yang aman mudah dikenali di Windows tanpa ornamen generik. |
| **Motion (Dial 1)** | Hover state, transisi chevron buka/tutup cepat (`<= 150ms`), progress bar nyata saat scan; tanpa animasi loop/pulse dekoratif; menghormati pengaturan animasi Windows (`SystemParameters.ClientAreaAnimation`). | Utilitas sistem harus terasa instan dan stabil, bukan ramai oleh animasi. |

## 2. Struktur Navigasi Nyata (7 Halaman, 0 Link Mati, R-24)

Sidebar ramping di kiri (dapat diperkecil dengan tombol hamburger yang menjaga label aksesibel):
1. **`Ringkasan`**: Status kapasitas seluruh drive lokal (`C:` & drive lain) lengkap dengan ceklis pemilihan target drive untuk dipindai, jumlah item per zona dari scan terakhir, dan tombol pindai dinamis.
2. **`Pembersihan`** *(Halaman utama pasca-scan, persis Versi A)*: Hero angka GB total + GB terpilih, grup `Zona Aman` (tercentang default) & grup `Perlu Persetujuan` (tidak tercentang default), chevron expand per kategori menampilkan daftar path & ukuran unik, tombol `Simulasi (Dry-Run)` dan tombol utama `Bersihkan (X GB)`.
3. **`Sistem & Driver`**: Daftar driver lama duplikat hasil `pnputil` (terverifikasi tidak aktif), status `DISM /AnalyzeComponentStore` (+ opsi `/ResetBase` tidak tercentang default), dan daftar `Event Logs` non-keamanan `>= 1 MB` (`Security` selalu dikecualikan), lengkap dengan pratinjau perintah resmi dan tombol elevasi Admin jika belum Admin.
4. **`Deteksi AI`**: Daftar folder zona abu-abu hasil `classifier.onnx`, menampilkan skor confidence, top-3 alasan pemicu, dan aksi `Tandai Aman Permanen` / `Jangan Hapus` (menyimpan ke `user_overrides.json`).
5. **`Dilindungi`**: Daftar transparan seluruh path yang dikunci Hard Blocklist + daftar pengecualian pribadi user (read-only untuk blocklist sistem, dapat dihapus untuk override user).
6. **`Riwayat Log`**: Daftar hasil simulasi & pembersihan sebelumnya (waktu, ruang bebas nyata, jumlah item berhasil/di-skip, tombol buka file log JSON).
7. **`Pengaturan`**: Toggle bahasa tampilan `Bahasa Indonesia / English` (beralih langsung di seluruh halaman via `ResourceDictionary`), toggle tema `Gelap / Terang`, umur minimal file temp (`min_age_hours`, default 24 jam), status model ONNX lokal, dan tombol buka folder konfigurasi.

## 3. State Wajib & Aksesibilitas (R-27, R-32, R-39)

- **Empty State:** Sebelum scan pertama, tampilkan penjelasan apa yang akan dipindai dan satu tombol jelas `Mulai Pindai Drive C:`. Jika suatu kategori 0 item, jelaskan bahwa tidak ada sampah terdeteksi di kategori itu.
- **Loading/Scanning State:** Tampilkan path direktori yang sedang dipindai, jumlah file terhitung real-time, dan tombol `Batalkan Pindai` yang benar-benar memicu `CancellationToken`.
- **Error State:** Tampilkan penyebab spesifik (mis. *"Akses ditolak untuk 12 file di Windows\Temp karena tidak dalam mode Administrator"*) beserta langkah lanjut yang bisa diklik.
- **Keyboard & Fokus:** Seluruh navigasi sidebar, checkbox, tombol chevron expand, dialog konfirmasi, dan tombol aksi dapat dijangkau dengan `Tab`/`Shift+Tab`, diaktifkan dengan `Enter`/`Space`, ditutup dengan `Escape`, dan memiliki focus ring kontras tinggi (`>= 3:1`) di kedua tema.
- **Copywriting (R-02, R-04, R-16, R-17):** Bahasa Indonesia lugas, tanpa em dash (`-` atau kata sambung biasa sebagai gantinya), tanpa emoji dekoratif, tanpa kata klise marketing (`AI Powered`, `Seamless`, `Revolutionary`), dan hanya menampilkan angka nyata hasil scan atau `0 B` sebelum scan.
