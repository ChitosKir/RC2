import os
import struct
import sys
import time
import zipfile

from rc2 import expand_key, encrypt_block, decrypt_block
from integrity import dm_hash, encrypt_etm, decrypt_etm, encrypt_file, decrypt_file


def diff_bits(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def make_sample_bmp(path: str, width: int = 16, height: int = 16) -> None:
    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            pixels.extend([x * 16 % 256, y * 16 % 256, (x + y) * 8 % 256])
    file_header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    dib_header = struct.pack(
        "<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 0, 0, 0, 0
    )
    with open(path, "wb") as f:
        f.write(file_header + dib_header + pixels)


def test_rfc_vectors() -> None:
    print("=== 1. Тест-векторы RFC 2268 ===")
    vectors = [
        ("0000000000000000", 63,  "0000000000000000", "ebb773f993278eff"),
        ("ffffffffffffffff", 64,  "ffffffffffffffff", "278b27e42e2f0d49"),
        ("3000000000000000", 64,  "1000000000000001", "30649edf9be7d2c2"),
        ("88",               64,  "0000000000000000", "61a8a244adacccf0"),
        ("88bca90e90875a",   64,  "0000000000000000", "6ccf4308974c267f"),
        ("88bca90e90875a7f0f79c384627bafb2", 64,  "0000000000000000", "1a807d272bbe5db1"),
        ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"),
        (
            "88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e",
            129,
            "0000000000000000",
            "5b78d3a43dfff1f1",
        ),
    ]
    for idx, (key_hex, eff_bits, pt_hex, expected) in enumerate(vectors, 1):
        K = expand_key(bytes.fromhex(key_hex), eff_bits)
        ct = encrypt_block(bytes.fromhex(pt_hex), K)
        dec = decrypt_block(ct, K)
        assert ct.hex() == expected, f"Тест {idx}: {ct.hex()} != {expected}"
        assert dec.hex() == pt_hex
        print(f"  #{idx} | T ={len(key_hex)//2:3d} Байт | T1 ={eff_bits:4d} Бит | {ct.hex()} [OK]")


def test_avalanche() -> None:
    print("\n=== 2. Лавинный эффект (RC2-128, блок 64 бита) ===")
    key = bytes.fromhex("0123456789abcdef0123456789abcdef")
    pt = b"TEST1234"
    base_K = expand_key(key, effective_bits=128)
    base_ct = encrypt_block(pt, base_K)

    pt_positions = [(0, 0), (0, 7), (2, 3), (3, 5), (4, 1), (5, 6), (6, 2), (7, 0)]
    print("  Изменение 1 бита в открытом тексте:")
    pt_pcts = []
    for byte_i, bit_i in pt_positions:
        mod_pt = bytearray(pt)
        mod_pt[byte_i] ^= 1 << bit_i
        mod_ct = encrypt_block(bytes(mod_pt), base_K)
        changed = diff_bits(base_ct, mod_ct)
        pct = changed / 64 * 100
        pt_pcts.append(pct)
        print(f"    байт {byte_i}, бит {bit_i}: изменилось {changed:2d}/64 бит ({pct:5.2f}%)")
    print(f"    Среднее по тексту: {sum(pt_pcts)/len(pt_pcts):.2f}%")

    key_positions = [(0, 0), (1, 4), (4, 2), (7, 7), (8, 0), (11, 3), (14, 5), (15, 0)]
    print("\n  Изменение 1 бита в ключе (128 бит):")
    key_pcts = []
    for byte_i, bit_i in key_positions:
        mod_key = bytearray(key)
        mod_key[byte_i] ^= 1 << bit_i
        mod_ct = encrypt_block(pt, expand_key(bytes(mod_key), effective_bits=128))
        changed = diff_bits(base_ct, mod_ct)
        pct = changed / 64 * 100
        key_pcts.append(pct)
        print(f"    байт {byte_i:2d}, бит {bit_i}: изменилось {changed:2d}/64 бит ({pct:5.2f}%)")
    print(f"    Среднее по ключу : {sum(key_pcts)/len(key_pcts):.2f}%")


def test_hash() -> None:
    print("\n=== 3. Хеш-функция Дэвиса — Мейера (64 бита) ===")
    samples = [b"", b"abc", b"TEST123!", b"TEST123@", b"a" * 15, b"a" * 16]
    for s in samples:
        print(f"  len ={len(s):3d} | {s!r:20s} -> {dm_hash(s).hex()}")
    h1 = dm_hash(b"TEST123!")
    h2 = dm_hash(b"TEST123 ")
    changed = diff_bits(h1, h2)
    print(f"  Лавинный эффект хеша (1 бит '!'>' '): {changed}/64 бит ({changed/64*100:.2f}%)")


def test_files_and_integrity() -> None:
    print("\n=== 4. Шифрование файлов (CBC + PKCS#7 + Encrypt-then-MAC) ===")
    master_key = b"my_super_secret_key_128"

    txt_path = os.path.join("demo_files", "sample.txt")
    bmp_path = os.path.join("demo_files", "sample.bmp")
    zip_path = os.path.join("demo_files", "sample.zip")

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("Тестовое сообщение для RC2-CBC + Davies-Meyer HMAC.\n" * 5)
    make_sample_bmp(bmp_path)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(txt_path, arcname="sample.txt")
        zf.write(bmp_path, arcname="sample.bmp")

    for src in (txt_path, bmp_path, zip_path):
        enc_path = src + ".rc2"
        dec_path = src + ".dec"
        encrypt_file(src, enc_path, master_key)
        decrypt_file(enc_path, dec_path, master_key)

        with open(src, "rb") as f1, open(dec_path, "rb") as f2:
            orig, rest = f1.read(), f2.read()
        assert orig == rest, f"Несовпадение файла {src}"
        print(
            f"  {os.path.basename(src):10s} | {len(orig):4d}Б -> {os.path.getsize(enc_path):4d}Б "
            f"| dm_hash={dm_hash(orig).hex()} == {dm_hash(rest).hex()} [OK]"
        )

    print("\n=== 5. Тест контроля целостности (порча 1 байта) ===")
    valid_enc = txt_path + ".rc2"
    with open(valid_enc, "rb") as f:
        packet = f.read()

    tamper_cases = [
        ("IV (байт 0)", 0),
        ("шифртекст (байт 10)", 10),
        ("HMAC-тег (последний байт)", len(packet) - 1),
    ]
    for label, pos in tamper_cases:
        bad = bytearray(packet)
        bad[pos] ^= 0x01
        bad_path = os.path.join("demo_files", "tampered.rc2")
        bad_out = os.path.join("demo_files", "tampered.out")
        if os.path.exists(bad_out):
            os.remove(bad_out)
        with open(bad_path, "wb") as f:
            f.write(bad)
        try:
            decrypt_file(bad_path, bad_out, master_key)
            raise AssertionError("Подмена не обнаружена!")
        except ValueError as err:
            assert not os.path.exists(bad_out)
            print(f"  Порча {label}: [ПЕРЕХВАЧЕНО] {err}")


def test_performance() -> None:
    print("\n=== 6. Замер производительности (64 КБ) ===")
    data = os.urandom(64 * 1024)
    key = b"bench_key_123456"

    t0 = time.perf_counter()
    packet = encrypt_etm(data, key)
    t1 = time.perf_counter()
    restored = decrypt_etm(packet, key)
    t2 = time.perf_counter()

    assert restored == data
    enc_s = t1 - t0
    dec_s = t2 - t1
    print(f"  Encrypt-then-MAC: {enc_s*1000:.1f} мс ({64/enc_s:.1f} КБ/с)")
    print(f"  Verify+Decrypt  : {dec_s*1000:.1f} мс ({64/dec_s:.1f} КБ/с)")


def run_cli() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        with open(sys.argv[2], "rb") as f:
            print(dm_hash(f.read()).hex())
        return
    if len(sys.argv) == 5 and sys.argv[1] in ("encrypt", "decrypt"):
        mode, src, dst, password = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
        key = password.encode("utf-8")
        try:
            if mode == "encrypt":
                encrypt_file(src, dst, key)
                print(f"Готово: {src} -> {dst}")
            else:
                decrypt_file(src, dst, key)
                print(f"Целостность подтверждена. Готово: {src} -> {dst}")
        except ValueError as err:
            print(err)
            sys.exit(1)
        return


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run_cli()
    else:
        test_rfc_vectors()
        test_avalanche()
        test_hash()
        test_files_and_integrity()
        test_performance()