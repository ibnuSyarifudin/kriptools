#!/usr/bin/env python3
"""
kriptool.py - Tools kripto-steganografi berbasis tabel periodik.

Alur:
    plaintext -> huruf (a-z) -> unsur (nomor atom 1-26) -> simbol unsur
              -> kode ASCII 8-bit per karakter simbol -> string biner
    string biner -> dilampirkan setelah end-marker JPEG (FF D9) / PNG (IEND)

Tanpa argumen (cukup ketik `kriptool`): mode interaktif berurutan
(key -> plaintext -> pilih tampilkan saja / sisipkan ke file foto).
Sub-command tetap tersedia: encrypt, embed, decrypt.
"""

import shutil
import struct
import sys
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated

app = typer.Typer(
    help="Kripto-steganografi tabel periodik: teks -> unsur -> biner -> lampiran foto.",
    add_completion=False,
    invoke_without_command=True,
)

# --------------------------------------------------------------------------
# Konstanta
# --------------------------------------------------------------------------

#: Unsur nomor atom 1..26 (H sampai Fe) untuk huruf a..z.
ELEMENTS = [
    "H", "He", "Li", "Be", "B", "C", "N", "O", "F", "Ne",
    "Na", "Mg", "Al", "Si", "P", "S", "Cl", "Ar", "K", "Ca",
    "Sc", "Ti", "V", "Cr", "Mn", "Fe",
]
LETTERS = "abcdefghijklmnopqrstuvwxyz"

#: Penanda payload agar dekripsi bisa memastikan ada data milik tool ini.
MAGIC = b"PTSTEGO1"
HEADER_SIZE = len(MAGIC) + 4  # MAGIC + panjang payload (uint32 big-endian)

#: Batas aman ukuran payload (byte). Mencegah file membengkak tak wajar.
MAX_PAYLOAD_BYTES = 1 * 1024 * 1024  # 1 MiB

SUPPORTED_EXT = {".jpg", ".jpeg", ".png"}
PNG_SIG = b"\x89PNG\r\n\x1a\n"

# Penanda khusus untuk karakter non-alfabet (agar dekripsi lossless):
#   spasi            -> "_"
#   huruf kapital    -> "^" + simbol unsur   (mis. "H" -> "^H"... lihat kode)
#   karakter lain    -> "#<kode unicode>;"   (mis. "1" -> "#49;")
SPACE_TOKEN = "_"
UPPER_TOKEN = "^"
CODE_START = "#"
CODE_END = ";"


#: Ikon gembok (grid sel; "#" = blok penuh 2 kolom, "." = kosong).
PADLOCK_GRID = [
    "..#####..",
    ".##...##.",
    ".##...##.",
    ".##...##.",
    "#########",
    "#########",
    "###...###",
    "###...###",
    "####.####",
    "####.####",
    "#########",
]
PADLOCK = "\n".join(
    "".join("██" if c == "#" else "  " for c in row) for row in PADLOCK_GRID
)

#: Font blok (gaya "ANSI Shadow", 6 baris) untuk tulisan logo.
FONT = {
    "c": [" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"],
    "y": ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "],
    "k": ["██╗  ██╗", "██║ ██╔╝", "█████╔╝ ", "██╔═██╗ ", "██║  ██╗", "╚═╝  ╚═╝"],
    "r": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "i": ["██╗", "██║", "██║", "██║", "██║", "╚═╝"],
    "p": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "],
    "t": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "o": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "l": ["██╗     ", "██║     ", "██║     ", "██║     ", "███████╗", "╚══════╝"],
}
FONT_HEIGHT = 6
BANNER_GAP = 3  # jarak antara gembok dan tulisan


def render_word(word: str = "cryptool") -> list:
    """Ubah kata menjadi baris-baris teks berfont blok.

    Args:
        word: Kata yang ditulis (huruf harus ada di FONT).

    Returns:
        List string, satu per baris font.
    """
    glyphs = [FONT[ch] for ch in word]
    return [
        "".join(g[r].ljust(max(len(x) for x in g)) for g in glyphs)
        for r in range(FONT_HEIGHT)
    ]


def show_banner() -> None:
    """Cetak banner: ikon gembok dan tulisan logo "cryptool", merah terang tebal.

    Jika terminal cukup lebar, tulisan diletakkan di sebelah kanan gembok
    (sejajar tengah). Jika tidak, tulisan dicetak tepat di bawah gembok
    agar tidak terpotong.
    """
    try:  # pastikan karakter blok bisa dicetak (mis. konsol Windows)
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    lock = PADLOCK.strip("\n").split("\n")
    lock_w = max(len(line) for line in lock)
    text = render_word()
    text_w = max(len(line) for line in text)
    red = bright = typer.colors.BRIGHT_RED

    typer.echo()
    if lock_w + BANNER_GAP + text_w <= shutil.get_terminal_size().columns:
        top = (len(lock) - FONT_HEIGHT) // 2
        for i, line in enumerate(lock):
            typer.secho(f"{line:<{lock_w}}", fg=red, bold=True, nl=False)
            row = text[i - top] if 0 <= i - top < FONT_HEIGHT else ""
            typer.secho(" " * BANNER_GAP + row, fg=bright, bold=True)
    else:
        for line in lock:
            typer.secho(line, fg=red, bold=True)
        for line in text:
            typer.secho(line, fg=bright, bold=True)
    typer.echo()


class StegoError(Exception):
    """Error yang dapat ditampilkan langsung ke pengguna."""


# --------------------------------------------------------------------------
# Pemetaan huruf <-> unsur
# --------------------------------------------------------------------------

def build_mapping(key: int = 0) -> dict:
    """Bangun pemetaan huruf -> simbol unsur dengan geser (shift) nomor atom.

    Nomor atom huruf = posisi huruf (a=1 ... z=26) + key, dengan wrap-around
    pada 26. Contoh key=3: a(1) -> 4 (Be), z(26) -> 29 -> 3 (Li).
    key=0 memberi pemetaan standar: a=H, b=He, ..., z=Fe.

    Args:
        key: Jumlah geser (boleh negatif atau lebih dari 26).

    Returns:
        Dict huruf kecil -> simbol unsur.
    """
    return {
        letter: ELEMENTS[(i + key) % len(ELEMENTS)]
        for i, letter in enumerate(LETTERS)
    }


def text_to_tokens(text: str, key: int = 0) -> list:
    """Ubah plaintext menjadi daftar token (simbol unsur atau penanda khusus).

    Args:
        text: Plaintext masukan.
        key: Jumlah geser nomor atom (default 0).

    Returns:
        List token string, satu token per karakter plaintext.
    """
    mapping = build_mapping(key)
    tokens = []
    for ch in text:
        if ch.isascii() and ch.isalpha():
            prefix = UPPER_TOKEN if ch.isupper() else ""
            tokens.append(prefix + mapping[ch.lower()])
        elif ch == " ":
            tokens.append(SPACE_TOKEN)
        else:
            tokens.append(f"{CODE_START}{ord(ch)}{CODE_END}")
    return tokens


def elements_to_text(elements: str, key: int = 0) -> str:
    """Ubah rangkaian simbol unsur (tanpa pemisah) kembali menjadi plaintext.

    Simbol unsur diawali huruf kapital dan diikuti paling banyak satu huruf
    kecil, sehingga rangkaian tanpa spasi tetap tidak ambigu.

    Args:
        elements: String gabungan, misal "OBMgMgP".
        key: Jumlah geser yang sama dengan saat enkripsi.

    Returns:
        Plaintext hasil dekripsi.

    Raises:
        StegoError: Jika ada simbol/format yang tidak dikenali.
    """
    reverse = {sym: letter for letter, sym in build_mapping(key).items()}
    out = []
    i, n = 0, len(elements)
    while i < n:
        c = elements[i]
        upper = False
        if c == UPPER_TOKEN:
            upper = True
            i += 1
            if i >= n:
                raise StegoError("Data rusak: penanda kapital tanpa huruf.")
            c = elements[i]
        if c == SPACE_TOKEN and not upper:
            out.append(" ")
            i += 1
        elif c == CODE_START and not upper:
            end = elements.find(CODE_END, i)
            if end == -1:
                raise StegoError("Data rusak: kode karakter tidak lengkap.")
            try:
                out.append(chr(int(elements[i + 1:end])))
            except (ValueError, OverflowError):
                raise StegoError("Data rusak: kode karakter tidak valid.")
            i = end + 1
        elif "A" <= c <= "Z":
            sym = c
            if i + 1 < n and "a" <= elements[i + 1] <= "z":
                sym += elements[i + 1]
                i += 1
            i += 1
            if sym not in reverse:
                raise StegoError(
                    f"Simbol '{sym}' tidak dikenal. Key salah atau data rusak?"
                )
            letter = reverse[sym]
            out.append(letter.upper() if upper else letter)
        else:
            raise StegoError(f"Karakter tak terduga '{c}'. Key salah atau data rusak?")
    return "".join(out)


# --------------------------------------------------------------------------
# Elemen <-> biner
# --------------------------------------------------------------------------

def elements_to_binary(elements: str) -> str:
    """Konversi string simbol unsur menjadi string biner (8 bit per karakter).

    Args:
        elements: String ASCII, misal "OBMgMgP".

    Returns:
        String berisi '0'/'1' tanpa spasi.
    """
    return "".join(format(ord(c), "08b") for c in elements)


def binary_to_elements(bits: str) -> str:
    """Konversi string biner (kelipatan 8 bit) kembali ke string ASCII.

    Args:
        bits: String '0'/'1'.

    Returns:
        String ASCII hasil decode.

    Raises:
        StegoError: Jika biner tidak valid.
    """
    if len(bits) % 8 != 0 or set(bits) - {"0", "1"}:
        raise StegoError("Biner tidak valid (harus kelipatan 8 bit, hanya 0/1).")
    return "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))


def bits_to_bytes(bits: str) -> bytes:
    """Kemas string biner menjadi byte sungguhan.

    Args:
        bits: String '0'/'1' dengan panjang kelipatan 8.

    Returns:
        Objek bytes.
    """
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def bytes_to_bits(data: bytes) -> str:
    """Bongkar byte menjadi string biner.

    Args:
        data: Data byte.

    Returns:
        String '0'/'1' (8 bit per byte).
    """
    return "".join(format(b, "08b") for b in data)


def encrypt_text(text: str, key: int = 0) -> tuple:
    """Pipeline enkripsi lengkap: plaintext -> token unsur -> biner.

    Args:
        text: Plaintext.
        key: Jumlah geser nomor atom (default 0).

    Returns:
        Tuple (daftar token, string biner).

    Raises:
        StegoError: Jika teks kosong.
    """
    if not text:
        raise StegoError("Plaintext tidak boleh kosong.")
    tokens = text_to_tokens(text, key)
    return tokens, elements_to_binary("".join(tokens))


# --------------------------------------------------------------------------
# Parsing format gambar
# --------------------------------------------------------------------------

def find_jpeg_end(data: bytes) -> int:
    """Cari offset tepat setelah marker EOI (FF D9) asli milik JPEG.

    Tidak sekadar mencari FF D9 pertama (thumbnail EXIF juga memuatnya),
    melainkan menelusuri segmen JPEG dan data entropi dengan benar.

    Args:
        data: Isi file JPEG.

    Returns:
        Offset byte setelah FF D9.

    Raises:
        StegoError: Jika struktur JPEG tidak valid.
    """
    if data[:2] != b"\xff\xd8":
        raise StegoError("Bukan file JPEG valid (SOI FF D8 tidak ditemukan).")
    n = len(data)
    pos = 2
    while pos < n:
        if data[pos] != 0xFF:
            raise StegoError("Struktur JPEG rusak (marker tidak ditemukan).")
        while pos < n and data[pos] == 0xFF:  # lewati byte pengisi FF
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            return pos
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:  # marker tanpa panjang
            continue
        if pos + 2 > n:
            break
        length = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += length
        if marker == 0xDA:  # SOS: lewati data entropi hingga marker berikutnya
            while True:
                i = data.find(b"\xff", pos)
                if i == -1 or i + 1 >= n:
                    raise StegoError("JPEG terpotong (EOI FF D9 tidak ditemukan).")
                nxt = data[i + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                    pos = i + 2
                elif nxt == 0xFF:
                    pos = i + 1
                else:
                    pos = i
                    break
    raise StegoError("JPEG terpotong (EOI FF D9 tidak ditemukan).")


def find_png_end(data: bytes) -> int:
    """Cari offset tepat setelah chunk IEND (termasuk CRC-nya).

    Args:
        data: Isi file PNG.

    Returns:
        Offset byte setelah chunk IEND.

    Raises:
        StegoError: Jika struktur PNG tidak valid.
    """
    if data[:8] != PNG_SIG:
        raise StegoError("Bukan file PNG valid (signature tidak cocok).")
    pos, n = 8, len(data)
    while pos + 8 <= n:
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        chunk_end = pos + 12 + length  # panjang + tipe + data + CRC
        if chunk_end > n:
            raise StegoError("PNG terpotong (chunk melebihi ukuran file).")
        if ctype == b"IEND":
            return chunk_end
        pos = chunk_end
    raise StegoError("PNG terpotong (chunk IEND tidak ditemukan).")


def find_image_end(data: bytes, path: Path) -> int:
    """Validasi format foto dan kembalikan offset akhir citra yang sah.

    Args:
        data: Isi file foto.
        path: Path file (untuk cek ekstensi).

    Returns:
        Offset setelah end-marker (EOI untuk JPEG, IEND untuk PNG).

    Raises:
        StegoError: Jika ekstensi/format tidak didukung.
    """
    if path.suffix.lower() not in SUPPORTED_EXT:
        raise StegoError(
            f"Ekstensi '{path.suffix}' tidak didukung. Gunakan .jpg, .jpeg, atau .png."
        )
    if data[:8] == PNG_SIG:
        return find_png_end(data)
    if data[:2] == b"\xff\xd8":
        return find_jpeg_end(data)
    raise StegoError("Isi file bukan JPEG maupun PNG (signature tidak dikenali).")


# --------------------------------------------------------------------------
# Embed & extract
# --------------------------------------------------------------------------

def read_file(path: Path) -> bytes:
    """Baca file sebagai bytes dengan error handling yang ramah.

    Args:
        path: Lokasi file.

    Returns:
        Isi file.

    Raises:
        StegoError: Jika file tidak ada / tidak bisa dibaca.
    """
    try:
        if not path.exists():
            raise StegoError(f"File tidak ditemukan: {path}")
        if not path.is_file():
            raise StegoError(f"Bukan file: {path}")
        return path.read_bytes()
    except PermissionError:
        raise StegoError(f"Tidak punya izin membaca: {path}")
    except OSError as exc:
        raise StegoError(f"Gagal membaca {path}: {exc}")


def build_payload(bits: str) -> bytes:
    """Bungkus string biner menjadi payload: MAGIC + panjang + data byte.

    Args:
        bits: String biner hasil enkripsi.

    Returns:
        Bytes siap dilampirkan.

    Raises:
        StegoError: Jika melebihi batas aman.
    """
    body = bits_to_bytes(bits)
    if len(body) > MAX_PAYLOAD_BYTES:
        raise StegoError(
            f"Payload {len(body)} byte melebihi batas aman {MAX_PAYLOAD_BYTES} byte."
        )
    return MAGIC + struct.pack(">I", len(body)) + body


def embed_payload(photo: Path, bits: str, output: Path) -> int:
    """Lampirkan payload di akhir foto (setelah EOI/IEND) lalu simpan.

    Jika foto sudah memuat lampiran lama, lampiran itu diganti.

    Args:
        photo: Foto sampul (.jpg/.jpeg/.png).
        bits: String biner yang disisipkan.
        output: File keluaran.

    Returns:
        Ukuran payload (byte) yang dilampirkan.

    Raises:
        StegoError: Jika foto invalid atau penulisan gagal.
    """
    data = read_file(photo)
    end = find_image_end(data, photo)
    payload = build_payload(bits)

    if output.resolve() == photo.resolve():
        raise StegoError("File output tidak boleh sama dengan file foto sumber.")
    if output.suffix.lower() not in SUPPORTED_EXT:
        raise StegoError("Ekstensi output harus .jpg, .jpeg, atau .png.")

    try:
        output.write_bytes(data[:end] + payload)
    except PermissionError:
        raise StegoError(f"Tidak punya izin menulis: {output}")
    except OSError as exc:
        raise StegoError(f"Gagal menulis {output}: {exc}")
    return len(payload)


def extract_bits(photo: Path) -> str:
    """Ekstrak string biner dari bagian setelah end-marker foto.

    Args:
        photo: Foto yang sudah di-embed.

    Returns:
        String biner tersembunyi.

    Raises:
        StegoError: Jika tidak ada payload yang valid.
    """
    data = read_file(photo)
    end = find_image_end(data, photo)
    tail = data[end:]
    if not tail:
        raise StegoError("Tidak ada data tersembunyi setelah end-marker foto.")
    if len(tail) < HEADER_SIZE or not tail.startswith(MAGIC):
        raise StegoError("Data setelah end-marker bukan payload tool ini.")
    length = struct.unpack(">I", tail[len(MAGIC):HEADER_SIZE])[0]
    body = tail[HEADER_SIZE:HEADER_SIZE + length]
    if len(body) != length:
        raise StegoError("Payload terpotong (file rusak atau tidak lengkap).")
    return bytes_to_bits(body)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _fail(exc: Exception) -> None:
    """Cetak pesan error ke stderr lalu keluar dengan kode 1.

    Args:
        exc: Exception yang akan ditampilkan.
    """
    typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=1)


KeyOpt = Annotated[
    int,
    typer.Option(
        "--key", "-k",
        help="Geser nomor atom (bilangan bulat). key=3: a(1)->4, z(26)->3 (wrap-around 26).",
    ),
]


def _ask_nonempty(label: str) -> str:
    """Tanya terus sampai jawaban tidak kosong.

    Args:
        label: Teks pertanyaan.

    Returns:
        Jawaban pengguna (tidak kosong).
    """
    while True:
        value = typer.prompt(label, default="", show_default=False)
        if value != "":
            return value
        typer.secho("Tidak boleh kosong, coba lagi.", fg=typer.colors.YELLOW)


def _ask_path(label: str, validate) -> tuple:
    """Tanya path file sampai lolos validasi.

    Args:
        label: Teks pertanyaan.
        validate: Fungsi (Path) -> hasil; melempar StegoError jika tidak valid.

    Returns:
        Tuple (Path, hasil validasi).
    """
    while True:
        raw = _ask_nonempty(label)
        path = Path(raw.strip().strip("\"'")).expanduser()
        try:
            return path, validate(path)
        except StegoError as exc:
            typer.secho(f"Error: {exc}", fg=typer.colors.RED)


def _ask_choice(options: list) -> str:
    """Tampilkan pilihan bernomor dan minta pengguna memilih salah satunya.

    Args:
        options: Daftar label pilihan (nomor mulai dari 1).

    Returns:
        Nomor pilihan sebagai string.
    """
    for i, label in enumerate(options, 1):
        typer.echo(f"   [{i}] {label}")
    valid = [str(i) for i in range(1, len(options) + 1)]
    while True:
        choice = typer.prompt("   Pilihan", default="1").strip()
        if choice in valid:
            return choice
        typer.secho(f"Pilih salah satu: {', '.join(valid)}.", fg=typer.colors.YELLOW)


def _default_output(photo: Path) -> Path:
    """Buat nama output bawaan, mis. cover.jpg -> cover_secret.jpg.

    Args:
        photo: Path foto sampul.

    Returns:
        Path output bawaan.
    """
    return photo.with_name(f"{photo.stem}_secret{photo.suffix}")


def parse_ciphertext(raw: str, key: int = 0) -> str:
    """Dekripsi ciphertext yang diketik: deret unsur atau biner 8-bit.

    Spasi (pemisah) diabaikan; spasi asli plaintext dilambangkan "_".

    Args:
        raw: Teks ciphertext, mis. "O B Mg Mg P" atau "01001111 01000010 ...".
        key: Jumlah geser yang sama dengan saat enkripsi.

    Returns:
        Plaintext hasil dekripsi.

    Raises:
        StegoError: Jika format tidak valid.
    """
    compact = "".join(raw.split())
    if not compact:
        raise StegoError("Ciphertext tidak boleh kosong.")
    if set(compact) <= {"0", "1"}:
        compact = binary_to_elements(compact)
    return elements_to_text(compact, key)


def interactive_encrypt(key: int) -> None:
    """Alur enkripsi interaktif: plaintext -> pilih keluaran.

    Args:
        key: Key yang sudah dimasukkan pengguna.
    """
    text = _ask_nonempty("2. Masukkan plaintext")
    try:
        tokens, bits = encrypt_text(text, key)
    except StegoError as exc:
        _fail(exc)

    typer.echo("3. Pilih keluaran:")
    choice = _ask_choice([
        "Tampilkan ciphertext saja",
        "Masukkan ke kode biner sebuah file foto",
    ])

    if choice == "1":
        typer.echo(f"\nElemen : {' '.join(tokens)}")
        typer.echo(
            f"Biner  : {' '.join(bits[i:i + 8] for i in range(0, len(bits), 8))}"
        )
        return

    photo, _ = _ask_path(
        "Path foto sampul (.jpg/.jpeg/.png)",
        lambda path: find_image_end(read_file(path), path),
    )
    default_out = _default_output(photo)
    while True:
        out_raw = typer.prompt("Nama file output", default=str(default_out))
        output = Path(out_raw.strip().strip("\"'")).expanduser()
        if output.exists() and not typer.confirm(
            f"{output} sudah ada. Timpa?", default=False
        ):
            continue
        try:
            size = embed_payload(photo, bits, output)
            if extract_bits(output) != bits:
                raise StegoError("Verifikasi gagal: data hasil embed tidak cocok.")
            break
        except StegoError as exc:
            typer.secho(f"Error: {exc}", fg=typer.colors.RED)
    typer.secho(
        f"\nBerhasil: {size} byte dilampirkan -> {output}", fg=typer.colors.GREEN
    )
    typer.echo("Untuk membaca kembali, jalankan kriptool lalu pilih Dekripsi.")


def interactive_decrypt(key: int) -> None:
    """Alur dekripsi interaktif: pilih sumber ciphertext -> tampilkan plaintext.

    Args:
        key: Key yang sudah dimasukkan pengguna.
    """
    typer.echo("2. Pilih sumber ciphertext:")
    choice = _ask_choice([
        "Ketik ciphertext (deret unsur atau biner)",
        "Baca dari kode biner file foto",
    ])

    try:
        if choice == "1":
            raw = _ask_nonempty("3. Masukkan ciphertext")
            plaintext = parse_ciphertext(raw, key)
        else:
            _, bits = _ask_path("3. Path foto yang berisi pesan", extract_bits)
            plaintext = elements_to_text(binary_to_elements(bits), key)
    except StegoError as exc:
        _fail(exc)

    typer.secho(f"\nPlaintext : {plaintext}", fg=typer.colors.GREEN, bold=True)
    typer.echo("(Jika hasilnya aneh, kemungkinan key tidak sama dengan saat enkripsi.)")


def interactive() -> None:
    """Mode interaktif: pilih mode -> key -> alur enkripsi atau dekripsi."""
    show_banner()
    typer.secho("  Kripto-steganografi Tabel Periodik\n", bold=True)

    typer.echo("Pilih mode:")
    mode = _ask_choice(["Enkripsi", "Dekripsi"])
    key = typer.prompt("1. Masukkan key (bilangan bulat)", default=0, type=int)

    if mode == "1":
        interactive_encrypt(key)
    else:
        interactive_decrypt(key)


@app.callback()
def main(ctx: typer.Context) -> None:
    """Tanpa sub-command, jalankan mode interaktif."""
    if ctx.invoked_subcommand is None:
        interactive()


@app.command()
def encrypt(
    text: Annotated[str, typer.Argument(help="Plaintext yang akan dienkripsi.")],
    key: KeyOpt = 0,
) -> None:
    """Enkripsi plaintext menjadi unsur lalu biner, dan tampilkan di terminal."""
    try:
        tokens, bits = encrypt_text(text, key)
    except StegoError as exc:
        _fail(exc)
    typer.echo(f"Elemen : {' '.join(tokens)}")
    typer.echo(f"Biner  : {' '.join(bits[i:i + 8] for i in range(0, len(bits), 8))}")


@app.command()
def embed(
    photo: Annotated[Path, typer.Option("--photo", "-p", help="Foto sampul (.jpg/.jpeg/.png).")],
    text: Annotated[str, typer.Option("--text", "-t", help="Plaintext yang disisipkan.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="File foto hasil (mis. secret.jpg).")],
    key: KeyOpt = 0,
) -> None:
    """Enkripsi plaintext dan lampirkan biner di akhir file foto."""
    try:
        _, bits = encrypt_text(text, key)
        size = embed_payload(photo, bits, output)
        # Verifikasi: baca ulang hasilnya dan pastikan identik.
        if extract_bits(output) != bits:
            raise StegoError("Verifikasi gagal: data hasil embed tidak cocok.")
    except StegoError as exc:
        _fail(exc)
    typer.secho(
        f"Berhasil: {size} byte dilampirkan -> {output}", fg=typer.colors.GREEN
    )


@app.command()
def decrypt(
    photo: Annotated[Path, typer.Argument(help="Foto yang sudah di-embed.")],
    key: KeyOpt = 0,
) -> None:
    """Ekstrak biner dari foto dan tampilkan plaintext aslinya."""
    try:
        bits = extract_bits(photo)
        plaintext = elements_to_text(binary_to_elements(bits), key)
    except StegoError as exc:
        _fail(exc)
    typer.echo(plaintext)


if __name__ == "__main__":
    app()