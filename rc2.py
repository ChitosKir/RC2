PITABLE = bytes([
    217,120,249,196, 25,221,181,237, 40,233,253,121, 74,160,216,157,
    198,126, 55,131, 43,118, 83,142, 98, 76,100,136, 68,139,251,162,
     23,154, 89,245,135,179, 79, 19, 97, 69,109,141,  9,129,125, 50,
    189,143, 64,235,134,183,123, 11,240,149, 33, 34, 92,107, 78,130,
     84,214,101,147,206, 96,178, 28,115, 86,192, 20,167,140,241,220,
     18,117,202, 31, 59,190,228,209, 66, 61,212, 48,163, 60,182, 38,
    111,191, 14,218, 70,105,  7, 87, 39,242, 29,155,188,148, 67,  3,
    248, 17,199,246,144,239, 62,231,  6,195,213, 47,200,102, 30,215,
      8,232,234,222,128, 82,238,247,132,170,114,172, 53, 77,106, 42,
    150, 26,210,113, 90, 21, 73,116, 75,159,208, 94,  4, 24,164,236,
    194,224, 65,110, 15, 81,203,204, 36,145,175, 80,161,244,112, 57,
    153,124, 58,133, 35,184,180,122,252,  2, 54, 91, 37, 85,151, 49,
     45, 93,250,152,227,138,146,174,  5,223, 41, 16,103,108,186,201,
    211,  0,230,207,225,158,168, 44, 99, 22,  1, 63, 88,226,137,169,
     13, 56, 52, 27,171, 51,255,176,187, 72, 12, 95,185,177,205, 46,
    197,243,219, 71,229,165,156,119, 10,166, 32,104,254,127,193,173,
])

MASK = 0xFFFF

shift_left = lambda x, n: ((x << n) | (x >> (16 - n))) & MASK
shift_right = lambda x, n: ((x >> n) | (x << (16 - n))) & MASK

SHIFTS = (1, 2, 3, 5)

def expand_key(key: bytes, effective_bits: int = 1024) -> list:
    if not 1 <= effective_bits <= 1024:
        raise ValueError("эффективная длина ключа: 1..1024 бит")
    if not 1 <= len(key) <= 128:
        raise ValueError("длина ключа: 1..128 байт")
    t = len(key)
    t8 = (effective_bits + 7) // 8
    tm = 0xFF >> (8 * t8 - effective_bits)

    L = bytearray(key) + bytearray(128 - t)
    for i in range(t, 128):
        L[i] = PITABLE[(L[i - 1] + L[i - t]) & 0xFF]

    L[128 - t8] = PITABLE[L[128 - t8] & tm]

    for i in range(127 - t8, -1, -1):
        L[i] = PITABLE[L[i + 1] ^ L[i + t8]]

    return [L[2 * i] | (L[2 * i + 1] << 8) for i in range(64)]


def encrypt_block(block: bytes, K: list) -> bytes:
    if len(block) != 8:
        raise ValueError("размер блока должен быть 8 байт")
    R = [int.from_bytes(block[i:i + 2], "little") for i in range(0, 8, 2)]
    j = 0

    def mix(i):
        nonlocal j
        R[i] = (R[i] + K[j]
                + (R[(i - 1) % 4] & R[(i - 2) % 4])
                + (~R[(i - 1) % 4] & MASK & R[(i - 3) % 4])) & MASK
        R[i] = shift_left(R[i], SHIFTS[i])
        j += 1

    def mash(i):
        R[i] = (R[i] + K[R[(i - 1) % 4] & 63]) & MASK

    for rnd in range(16):
        for i in range(4):
            mix(i)
        if rnd in (4, 10):
            for i in range(4):
                mash(i)

    return b"".join(x.to_bytes(2, "little") for x in R)

def decrypt_block(block: bytes, K: list) -> bytes:
    if len(block) != 8:
        raise ValueError("размер блока должен быть 8 байт")
    R = [int.from_bytes(block[i:i + 2], "little") for i in range(0, 8, 2)]
    j = 63

    def r_mix(i):
        nonlocal j
        R[i] = shift_right(R[i], SHIFTS[i])
        R[i] = (R[i] - K[j]
                - (R[(i - 1) % 4] & R[(i - 2) % 4])
                - (~R[(i - 1) % 4] & MASK & R[(i - 3) % 4])) & MASK
        j -= 1

    def r_mash(i):
        R[i] = (R[i] - K[R[(i - 1) % 4] & 63]) & MASK

    for rnd in range(16):
        for i in (3, 2, 1, 0):
            r_mix(i)
        if rnd in (4, 10):
            for i in (3, 2, 1, 0):
                r_mash(i)

    return b"".join(x.to_bytes(2, "little") for x in R)

if __name__ == "__main__":
    # Формат: (ключ_hex, эффективные_биты_T1, открытый_текст_hex, ожидаемый_шифртекст_hex)
    rfc_vectors = [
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

    print("=== Проверка эталонных векторов RFC 2268 ===")
    for idx, (key_hex, eff_bits, pt_hex, expected_hex) in enumerate(rfc_vectors, 1):
        key = bytes.fromhex(key_hex)
        pt = bytes.fromhex(pt_hex)
        K = expand_key(key, eff_bits)

        ct = encrypt_block(pt, K)
        dec = decrypt_block(ct, K)

        assert ct.hex() == expected_hex, f"Тест {idx}: {ct.hex()} != {expected_hex}"
        assert dec == pt, f"Тест {idx}: ошибка расшифрования"
        print(f"Тест #{idx} (T={len(key):2d}Б, T1={eff_bits:3d} бит): [OK] -> {ct.hex()}")

    print("\n=== Пример шифрования 8-байтного текста ===")
    key = b"secret key"
    K_128 = expand_key(key, effective_bits=128)
    K_40 = expand_key(key, effective_bits=40)

    text1 = b"BANANAS!"

    ct1 = encrypt_block(text1, K_128)
    ct_40 = encrypt_block(text1, K_40)
    restored = decrypt_block(ct1, K_128)

    assert restored == text1
    print(f"Исходный текст (8 байт)          : {text1.decode()}")
    print(f"Шифртекст (ключ 128 бит)         : {ct1.hex()}")
    print(f"Расшифрованный текст             : {restored.decode()}")
    print(f"Тот же ключ, но T1 = 40 бит      : {ct_40.hex()}")