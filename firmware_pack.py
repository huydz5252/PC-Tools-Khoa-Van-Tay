"""Package or verify STM32F103 binaries offline. Requires OpenSSL and heatshrink."""
import argparse
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import sys

APP_BYTES = 60 * 1024
WINDOW_BITS = 8
LOOKAHEAD_BITS = 4
MAGIC = b"HSFW"
HEADER = struct.Struct("<4sBBBII32s")
MAX_COMPRESSED = (APP_BYTES * 9 + 7) // 8
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def read_limited(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Tệp vượt giới hạn {limit} byte: {path}")
    return data


def check_image(image):
    if not 8 <= len(image) <= APP_BYTES or image.startswith(b":"):
        raise ValueError("Cần ảnh BIN STM32 từ 8 đến 61440 byte.")
    sp, reset = struct.unpack_from("<II", image)
    if not (0x20000000 <= sp <= 0x20005000
            and 0x08000000 <= reset < 0x08000000 + APP_BYTES and reset & 1):
        raise ValueError(f"Vector STM32 không hợp lệ: SP={sp:#010x}, Reset={reset:#010x}")


def run(program, *args):
    return subprocess.run([str(program), *map(str, args)], check=True,
                          stdout=subprocess.PIPE).stdout


def check_key(openssl, key, public):
    args = ["ec", "-in", key, "-pubout", "-conv_form", "uncompressed", "-outform", "DER"]
    if public:
        args.insert(1, "-pubin")
    der = run(openssl, *args)
    if len(der) != len(P256_SPKI_PREFIX) + 64 or not der.startswith(P256_SPKI_PREFIX):
        raise ValueError("Khóa phải là ECDSA P-256 (prime256v1).")


def codec(heatshrink, mode, data, directory, limit):
    source = directory / "codec.in"
    destination = directory / "codec.out"
    source.write_bytes(data)
    run(heatshrink, mode, "-w", WINDOW_BITS, "-l", LOOKAHEAD_BITS, source, destination)
    return read_limited(destination, limit)


def pack(args, directory):
    image = read_limited(args.input, APP_BYTES)
    check_image(image)
    check_key(args.openssl, args.key, public=False)
    compressed = codec(args.heatshrink, "-e", image, directory, MAX_COMPRESSED)
    header = HEADER.pack(MAGIC, 1, WINDOW_BITS, LOOKAHEAD_BITS, len(image),
                         len(compressed), hashlib.sha256(image).digest())
    signed_file = directory / "signed-data"
    signed_file.write_bytes(header + compressed)
    signature = run(args.openssl, "dgst", "-sha256", "-sign", args.key, signed_file)
    return header + compressed + signature, f"BIN {len(image)} B, heatshrink {len(compressed)} B"


def unpack(args, directory):
    package = read_limited(args.input, HEADER.size + MAX_COMPRESSED + 72)
    if len(package) < HEADER.size:
        raise ValueError("Gói thiếu header.")
    magic, version, window, lookahead, raw_size, compressed_size, digest = HEADER.unpack_from(package)
    if (magic, version, window, lookahead) != (MAGIC, 1, WINDOW_BITS, LOOKAHEAD_BITS):
        raise ValueError("Header HSFW hoặc phiên bản không hợp lệ.")
    end = HEADER.size + compressed_size
    if not (8 <= raw_size <= APP_BYTES and 1 <= compressed_size <= MAX_COMPRESSED
            and 8 <= len(package) - end <= 72):
        raise ValueError("Kích thước gói không hợp lệ.")
    check_key(args.openssl, args.key, public=True)
    signed_file = directory / "signed-data"
    signature_file = directory / "signature.der"
    signed_file.write_bytes(package[:end])
    signature_file.write_bytes(package[end:])
    try:
        run(args.openssl, "dgst", "-sha256", "-verify", args.key, "-signature",
            signature_file, signed_file)
    except subprocess.CalledProcessError as error:
        raise ValueError("Xác minh chữ ký ECDSA thất bại.") from error
    image = codec(args.heatshrink, "-d", package[HEADER.size:end], directory, raw_size)
    if len(image) != raw_size or hashlib.sha256(image).digest() != digest:
        raise ValueError("BIN giải nén sai độ dài hoặc SHA-256.")
    check_image(image)
    return image, f"Chữ ký hợp lệ, SHA-256 BIN {digest.hex()}"


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors='backslashreplace')
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("pack", "unpack"):
        command = modes.add_parser(mode)
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
        command.add_argument("--key", required=True, type=Path,
                             help="PEM riêng khi pack, PEM công khai khi unpack")
        command.add_argument("--heatshrink", default="heatshrink")
        command.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    try:
        for attribute in ("heatshrink", "openssl"):
            executable = shutil.which(getattr(args, attribute))
            if executable is None:
                raise ValueError(f"Không tìm thấy {attribute}. Kiểm tra PATH hoặc --{attribute}.")
            setattr(args, attribute, Path(executable).resolve())
        with tempfile.TemporaryDirectory() as temporary:
            operation = pack if args.mode == "pack" else unpack
            data, message = operation(args, Path(temporary))
        with args.output.open("xb") as stream:
            stream.write(data)
        print(f"{message}. Đã ghi {args.output} ({len(data)} B).")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Lỗi: {error}\n")


if __name__ == "__main__":
    main()
