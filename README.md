# Clarissa OS (Android 11) — Rust + WebAssembly

Sistem Android 11 mini yang dibangun dari nol pakai Rust, jalan di browser.
Arsitekturnya meniru pendekatan Mungil: interpreter ARM64 tanpa JIT,
syscall Linux/Android diterjemahkan (di-rewrite) ke host, semua dikompilasi
ke WebAssembly. Bukan emulator full-system, bukan cloud phone.

## Status sekarang (teruji)
- Interpreter ARM64 (Rust → WASM 32 KB): MOVZ/MOVK, ADD/SUB imm+reg,
  ADDS/SUBS/CMP, LDR/STR, LDRB/STRB, B/BL, B.cond, CBZ/CBNZ, SVC, RET, NOP
- Penerjemah syscall: `write`, `getpid`, `exit` (konvensi Linux ARM64, x8)
- Program ARM64 asli jalan: cetak pesan + loop 1..100 = 5050, 413 instruksi
- Loader ELF64 ARM64: validasi header, muat segmen PT_LOAD ke RAM tamu, lompat ke entry point
- Parser + installer APK tanpa dependensi: validasi ZIP, AndroidManifest.xml,
  classes.dex, library native `lib/*.so`, ukuran terpasang
- Kulit Android 11 di browser: Berkas, Terminal, Task Manager, Pengaturan,
  Pasang APK (pilih file .apk, maks 8 MB), Play Store (roadmap)
- RAM tamu interpreter 64 KB
- Binder mini: Parcel (marshalling i32/i64/string/bytes + interface token), ServiceManager (handle + transact + ping/descriptor), PackageManager di atas Binder (pasang/daftar/cek paket)
- Class loading + method resolution DEX asli: type_ids/method_ids/class_data (ULEB128)/code_item terbaca, method dicari pakai nama kelas+method lalu dijalankan, invoke-static format 35c asli + invoke-static/range, argumen int di register parameter terakhir — 15 tes lolos

## Target: sampai bisa Play Store dan install aplikasi
Jujur soal jalurnya:

1. ✅ Interpreter ARM64 + penerjemah syscall
2. ✅ Parser + installer APK
3. 🔄 Loader ELF64 ARM64 selesai (PT_LOAD, entry point); linker dinamis berikutnya
4. 🔄 Runtime DEX mini: parser header classes.dex + interpreter bytecode mini selesai (const, move, add/sub/mul-int, if-eq/if-ne, goto, return; loop 1..100 = 5050 teruji); invoke-static + move-result selesai (method kuadrat(71)=5041 teruji), string pool + class_defs DEX terbaca; class loading + method resolution dari classes.dex asli selesai (method static dicari pakai nama lalu dijalankan, invoke-static 35c asli); berikutnya objek/string + method framework (mis. Log/TextView) dan invoke-virtual/direct
5. 🔄 Framework mini: Activity lifecycle (onCreate sampai onDestroy) + TextView + render teks selesai; Binder mini + PackageManager, Intent + ActivityManager, NotificationManager + ContentProvider mini selesai; SurfaceFlinger berikutnya
6. 🔄 Toko aplikasi sendiri: Clarissa Store katalog+pasang+buka selesai di kulit browser; unduh APK dari server berikutnya
7. ⚠️ Play Store resmi Google butuh Google Mobile Services + sertifikasi
   Google. Itu tidak bisa ditiru secara bebas/ilegal. Target realistisnya
   toko aplikasi sendiri yang kompatibel APK, plus sideload APK dari luar.

Interpreter tanpa JIT akan lambat untuk game berat. Itu trade-off yang sama
dengan Mungil: kecil dan ringan, bukan kencang.

## Jalan
```sh
cargo test --release
cargo run --release
cargo build --release --target wasm32-unknown-unknown --lib
```
Buka `index.html` di browser (WASM tertanam base64, satu file 49 KB).

## Lisensi
MIT
