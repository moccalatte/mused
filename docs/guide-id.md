# Panduan mused (Bahasa Indonesia)

mused = satu binary, tiga pintu untuk memakai akun Muse (muse.ai)
milikmu sendiri dari alat lain:

1. **ACP** — Muse jadi agent di editor/UI kamu (Troupe, T3 Code, Zed).
2. **MCP** — agent lain jadi mandor, Muse jadi worker-nya.
3. **OpenAI-compatible** — Muse jadi "model" untuk app yang makan API OpenAI.

> **Peringatan jujur:** ini fork tidak resmi, bukan produk Meta AI.
> mused memakai protokol web muse.ai dengan cookie sesi akunmu
> sendiri. Itu bisa melanggar ketentuan layanan dan akun bisa
> dibatasi/dibanned. Pakai akun yang rela kamu korbankan, jangan akun
> utama kalau tidak berani ambil risiko.

## 1. Install

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/moccalatte/mused/main/install.ps1 | iex
mused --version
```

Kalau Cargo/network Windows-mu bermasalah (error Schannel
`SEC_E_NO_CREDENTIALS`), pakai bundle offline: ekstrak, lalu
`cargo build --release --offline --locked --bin mused`
(semua dependency sudah di folder `vendor/`), atau pakai `mused.exe`
siap pakai bila ada di bundle.

### macOS / Linux

```sh
curl -fsSL https://raw.githubusercontent.com/moccalatte/mused/main/install.sh | sh
mused --version
```

macOS: binary belum di-notarize Apple; kalau Gatekeeper menolak,
klik kanan → Open, atau `xattr -d com.apple.quarantine ./mused`.

Build sendiri dari source juga bisa (Rust 1.85+):
`cargo build --release --locked --bin mused`.

## 2. Login akun Muse kamu

```sh
mused login     # lewat browser, ikuti petunjuknya
mused doctor    # harus menunjukkan authenticated
mused usage     # sisa kuota/plan
```

Headless/SSH: `mused login --manual` (tempel Cookie header) atau
`mused login --from-file jar.txt`.
Akun kedua: `mused --account beta login`, lalu semua perintah
tambah `--account beta`. Daftar akun: `mused accounts`.
Keluar: `mused logout`.

Kredensial disimpan di `~/.config/mused/` (izin 0600 di Unix;
di Windows di folder profil user). Jangan bagikan file itu ke siapa pun.

## 3. Pintu ACP — chat langsung di Troupe/T3/Zed

Daftarkan custom agent:

```json
{
  "name": "Muse (mused)",
  "command": "mused",
  "args": ["acp"]
}
```

Di Troupe: Settings → Agents → Add custom agent → tempel JSON di atas.
Di Zed/T3: tambahkan agent server dengan command `mused`, args `acp`.
Lalu chat baru, pilih agent itu, prompt biasa. Muse bisa baca/tulis
file di folder project yang kamu buka (terkurung di folder itu,
file rahasia seperti `.env` ditolak), generate gambar, rakit video
pakai code/FFmpeg, riset, dll. File hasil (gambar/video) mendarat di
subfolder `mused-media/` di workspace kamu.

Mode izin default `smart` (lihat bagian 6). Ganti:
`mused acp --mode ask` (tanya semua) / `auto_edits` / `full_auto`.

## 4. Pintu MCP — agent lain jadi mandor

Contoh config (Claude Code, Cursor, T3, dll):

```json
{
  "mcpServers": {
    "mused": { "command": "mused", "args": ["mcp", "--profile", "delegate"] }
  }
}
```

Profil `delegate` = 11 tool inti (kirim tugas, tunggu hasil, riwayat,
file, upload/download, approval). Tanpa `--profile delegate` dapat
27 tool penuh. Lalu suruh mandormu: "pakai Muse untuk riset X,
bangun Y, download hasilnya". Mandor mengirim tugas, menunggu,
memeriksa, dan memberi koreksi di thread yang sama.

## 5. Pintu OpenAI-compatible — Muse jadi model

```sh
MUSED_SERVE_TOKEN=rahasia-kamu mused serve
# default: http://127.0.0.1:18612  (--host/--port untuk ganti)
```

Tes:

```sh
curl http://127.0.0.1:18612/v1/models -H "Authorization: Bearer rahasia-kamu"
curl http://127.0.0.1:18612/v1/chat/completions \
  -H "Authorization: Bearer rahasia-kamu" -H "Content-Type: application/json" \
  -d '{"model":"muse-side","messages":[{"role":"user","content":"halo"}]}'
```

Model: `muse-side`/`muse` (side chat persisten, disarankan),
`muse-main` (chat utama), `muse-ephemeral` (sekali jalan).
App apa pun yang makan API OpenAI tinggal diarahkan base URL-nya ke
`http://127.0.0.1:18612/v1` + token di atas. Jangan bind ke jaringan
luar tanpa token; mused menolak bind non-loopback tanpa token.
Catatan: streaming konten keluar di akhir turn (bukan per token),
`usage` angka estimasi, parameter sampling diterima tapi diabaikan.

## 6. Smart auto-approve (penting)

Default **nyala**, tapi berjenjang, bukan izinkan-semua:

| Tier | Contoh | Perilaku |
| --- | --- | --- |
| Hijau | baca file aman, riset, edit file kerja, generate media, tes/build, `git commit` | auto-approve |
| Kuning | install paket, `git push` non-force, download, POST biasa | auto-approve, tercatat |
| Merah | bayar/checkout, kredensial/secret, hapus permanen, force-push, kirim pesan/posting keluar, `sudo`, ubah izin/akun | **tidak pernah auto-approve**, di mode apa pun |
| Tidak dikenal | sisanya | tanya manusia |

Semua keputusan tercatat di `approvals.log` di folder config.
Approval hanya bisa "allow once", tidak ada allow selamanya.
Matikan: `MUSED_SMART_APPROVE=0` atau flag `--no-smart-approve`;
mode `ask` untuk ditanya semuanya.

Jujurnya: classifier ini heuristik pencocokan pola, bukan sandbox.
Tes/build/install menjalankan kode project-mu sendiri. Upload file
lewat POST biasa masih tier kuning (payload tidak terlihat classifier),
jadi jangan suruh agent upload file rahasia ke mana pun.

## 7. Berhenti / uninstall

- Stop server: Ctrl+C di terminal `mused serve`/`mused mcp`.
- Logout: `mused logout`.
- Uninstall: hapus binary `mused`/`mused.exe` dan folder
  `~/.config/mused/` (berisi kredensial — hapus kalau sudah tidak pakai).
- Update: `mused update`.

## Batasan yang perlu tahu

- Generate video bisa terblokir region akun (error jujur dari Muse);
  rakit video pakai code/FFmpeg jalan.
- Binary Windows/macOS/arm64 dibangun+smoke-test CI di runner resmi,
  belum teruji fisik oleh maintainer — laporkan bug kalau ketemu.
- Satu proses mused per akun; multi-akun bersamaan = proses terpisah.
