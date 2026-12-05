"""ЛР №7, пп.2–11: SHA-256, HMAC-SHA256, AES-256-GCM. Запуск: python lab7_experiments.py"""
import hashlib, hmac, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def bits_diff(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def flip_char(s: str, i: int) -> str:
    return s[:i] + chr(ord(s[i]) ^ 1) + s[i + 1:]   # змінюємо один символ (молодший біт коду)

# п.2
msg = "2026_kbzi-23-1_Kaliy_Kostia_варіант:6"
m = msg.encode("utf-8")
print("п.2  Рядок:", msg, f"({len(m)} байт UTF-8)")

# п.3–4
h1 = hashlib.sha256(m).digest()
msg2 = flip_char(msg, 0)                 # '2026' -> '3026'
h2 = hashlib.sha256(msg2.encode()).digest()
print("п.3  Хеш №1:", h1.hex())
print("п.4  Змінений рядок:", msg2)
print("     Хеш №2:", h2.hex())
print(f"     Змінилось бітів: {bits_diff(h1, h2)}/256 ({bits_diff(h1, h2)/256:.1%}), "
      f"однакових hex-символів на тих самих позиціях: {sum(a == b for a, b in zip(h1.hex(), h2.hex()))}/64")

# п.5
k1 = secrets.token_bytes(32)
mac1 = hmac.new(k1, m, hashlib.sha256).digest()
print("п.5  Ключ №1:", k1.hex())
print("     HMAC №1:", mac1.hex())

# п.6
m_mod = msg2.encode()
ok6 = hmac.compare_digest(hmac.new(k1, m_mod, hashlib.sha256).digest(), mac1)
print("п.6  Перевірка зміненого повідомлення відносно HMAC №1:", "УСПІХ" if ok6 else "ВІДМОВА")

# п.7
bit = secrets.randbelow(256)
k2 = bytearray(k1); k2[bit // 8] ^= 1 << (bit % 8); k2 = bytes(k2)
print(f"п.7  Ключ №2 (інвертовано біт №{bit}):", k2.hex(), "| різниця з Ключем №1:", bits_diff(k1, k2), "біт")

# п.8
ok8 = hmac.compare_digest(hmac.new(k2, m, hashlib.sha256).digest(), mac1)
print("п.8  Перевірка HMAC №1 Ключем №2:", "УСПІХ" if ok8 else "ВІДМОВА")

# п.9
mac2 = hmac.new(k2, m, hashlib.sha256).digest()
d = bits_diff(mac1, mac2)
print("п.9  HMAC №2:", mac2.hex())
print(f"     Змінилось бітів: {d}/256 ({d/256:.1%})")

# п.10
key = AESGCM.generate_key(bit_length=256)
nonce = secrets.token_bytes(12)
ct_tag = AESGCM(key).encrypt(nonce, m, None)
ct, tag = ct_tag[:-16], ct_tag[-16:]
print("п.10 AES-256-GCM ключ:", key.hex())
print("     Nonce (96 біт):  ", nonce.hex())
print("     Шифротекст:      ", ct.hex(), f"({len(ct)} байт)")
print("     Тег (128 біт):   ", tag.hex())
print("     Контроль: розшифрування оригіналу ->", AESGCM(key).decrypt(nonce, ct_tag, None).decode())

# п.11
bad = bytearray(ct); bad[0] ^= 0x01
try:
    AESGCM(key).decrypt(nonce, bytes(bad) + tag, None)
    print("п.11 Розшифрування зміненого шифротексту: УСПІХ (!)")
except InvalidTag:
    print("п.11 Змінений шифротекст (байт 0 ^ 0x01):", bytes(bad).hex())
    print("     Розшифрування: ВІДМОВА — InvalidTag, відкритий текст не повернуто")
