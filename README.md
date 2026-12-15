# kriptool.py — Kripto-Steganografi Tabel Periodik

Tool CLI Python: teks → unsur tabel periodik → biner → dilampirkan di akhir file foto (JPEG/PNG).

## Instalasi

Butuh Python 3.9+.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .            # dari folder ini; memasang perintah `kriptool` + typer
```

Setelah itu cukup ketik `kriptool` dari terminal mana pun (selama venv aktif).
Tanpa instalasi: `python kriptool.py`.

## Mode Interaktif (cukup ketik `kriptool`)

Tanpa argumen, program menampilkan banner lalu bertanya berurutan.
Mulai dengan memilih mode: **[1] Enkripsi** atau **[2] Dekripsi**, lalu:

**Enkripsi**
1. **Key** (bilangan bulat, Enter = 0)
2. **Plaintext**
3. **Keluaran**: `[1]` tampilkan ciphertext saja, atau `[2]` masukkan ke kode biner file foto
   (lalu diminta path foto dan nama file output; bawaan `nama_secret.ext`).

**Dekripsi**
1. **Key** (harus sama dengan saat enkripsi)
2. **Sumber ciphertext**: `[1]` ketik sendiri (deret unsur seperti `O B Mg Mg P`, atau biner 8-bit),
   atau `[2]` baca dari file foto hasil embed.
3. Masukkan ciphertext / path foto, lalu plaintext ditampilkan.

Sub-command `encrypt`, `embed`, `decrypt` di bawah tetap bisa dipakai.

## Cara Kerja

1. Huruf a–z dipetakan ke unsur berdasarkan nomor atom: `a=1→H, b=2→He, c=3→Li, … , z=26→Fe`.
2. Simbol unsur digabung (mis. `OBMgMgP`), lalu tiap karakternya diubah ke ASCII 8-bit.
3. Biner dikemas menjadi byte dan dilampirkan setelah end-marker foto
   (JPEG: setelah `FF D9`, PNG: setelah chunk `IEND`).
   Format payload: `PTSTEGO1` (magic) + panjang (4 byte) + data.
4. Foto tetap valid karena viewer berhenti membaca di end-marker.

Karakter non-alfabet (agar dekripsi tidak kehilangan data):

| Karakter | Token |
|---|---|
| spasi | `_` |
| huruf kapital | `^` + simbol unsur |
| angka / simbol / lainnya | `#<kode unicode>;` (mis. `1` → `#49;`) |

## Penggunaan

```bash
# 1. Enkripsi (hanya tampilkan hasil)
kriptool encrypt "hello"
# Elemen : O B Mg Mg P
# Biner  : 01001111 01000010 01001101 01100111 01001101 01100111 01010000

# 2. Embed ke foto
kriptool embed --photo cover.jpg --text "hello" --output secret.jpg

# 3. Dekripsi
kriptool decrypt secret.jpg
# hello
```

> **Catatan contoh:** `hello` = h(8)→**O**, e(5)→**B**, l(12)→**Mg**, o(15)→**P**,
> jadi hasilnya `O B Mg Mg P`, bukan `H He Li Li O`.

### Opsi `--key` (geser nomor atom)

`--key N` menggeser nomor atom setiap huruf sebanyak N, dengan wrap-around setelah 26.

```bash
kriptool encrypt "az" --key 3
# Elemen : Be Li      (a: 1+3=4 -> Be,  z: 26+3=29 -> 3 -> Li)

kriptool embed -p cover.png -t "hello" -o secret.png --key 3
kriptool decrypt secret.png --key 3
```

| key | a (1) | z (26) |
|---|---|---|
| 0 (default) | 1 → H | 26 → Fe |
| 3 | 4 → Be | 29 → 3 → Li |
| -1 | 26 → Fe | 25 → Mn |

Key bisa negatif atau lebih dari 26 (key 26 sama dengan key 0). Dekripsi harus memakai
key yang sama; key yang salah menghasilkan teks yang salah tanpa pesan error,
karena semua simbol tetap valid.

## Error Handling

File tidak ada, ekstensi tidak didukung, signature bukan JPEG/PNG, file terpotong,
tidak ada payload, payload > 1 MiB, output sama dengan sumber, dan izin akses —
semuanya menampilkan pesan error dan keluar dengan kode 1. Setelah embed, program
membaca ulang file hasil untuk memverifikasi payload.

## Batasan Keamanan (penting)

- **Bukan steganografi sejati.** Data ada di akhir file dan terlihat dengan
  `xxd secret.jpg | tail` atau `strings`. Siapa pun yang tahu
  skemanya bisa membacanya, dan key geser hanya 26 kemungkinan.
- Substitusi 1:1 bersifat monoalfabetik, mudah dipecahkan dengan analisis frekuensi
  (termasuk dengan `--key`: hanya ada 26 kemungkinan geser, jadi mudah ditebak). Untuk kerahasiaan nyata,
  enkripsi dulu dengan AES (mis. library `cryptography`).
- Lampiran hilang jika foto diproses ulang (kompres/upload ke media sosial).
- Untuk penyembunyian visual yang sesungguhnya, gunakan LSB pada piksel (PNG).
