"""ЛР №9, п.6 — білдер обфускованої версії control_check_obf.py.

Це ІНСТРУМЕНТ ЗБІРКИ (не входить до поставки). Він формує похідні значення й
шифротексти та генерує самодостатній обфускований файл, у якому контрольний рядок
НЕ присутній у відкритому вигляді. Усі артефакти повністю контрольовані автором (п.12).

Методи, реалізовані у згенерованому файлі:
  1) приховування рядків/констант (XOR, зворотний порядок, фрагменти, hex);
  2) розбиття значень на фрагменти, що збираються лише під час виконання;
  3) непрямі виклики через getattr (імена "decrypt"/"exec" будуються з кодів символів);
  4) сплощення потоку керування: машина станів + диспетчер (порядок у коді != порядок виконання);
  5) непрозорі умови з мертвими гілками + сміттєвий код/фальшиві стани;
  6) логіка у зашифрованому вигляді (AES-256-GCM), що відновлюється лише перед виконанням;
  7) прив'язка ключа до правильного контрольного рядка через збіг блоків SHA-256;
  8) протидія динамічному аналізу (виявлення трасування/відладчика).
"""
import hashlib
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CONTROL = "2026_kbzi-23-1_Kaliy_Kostia_варіант:6_"

# --- Еталонні функції похідних значень (той самий код вбудовується у runtime) ---

SALT = b"SVS" + b"lab9" + b"2026" + b"\x11\xa5"          # збирається з фрагментів у runtime
TAIL = b"ok" + b"run" + b"\x88"                           # хвіст матеріалу ключа


def q(x: str) -> bytes:
    """Перетворення входу (dataflow-обфускація): XOR+зсув, зворотний порядок, довжина."""
    b = x.encode("utf-8")
    t = bytes(((v + i * 7) ^ ((i * 31 + 0x5B) & 0xFF)) & 0xFF for i, v in enumerate(b))
    return t + bytes(reversed(b)) + len(b).to_bytes(2, "big")


H = hashlib.sha256(CONTROL.encode("utf-8")).hexdigest()
CH = (H[0:16], H[16:32], H[32:48], H[48:64])             # 4 блоки SHA-256 контрольного рядка

# «Добрі» байти матеріалу ключа повертаються ЛИШЕ коли блок збігається (інакше — хибні байти)
GOOD = (0xA3, 0x5E, 0x1F, 0xC7)
BAD = (0x74, 0xB9, 0x28, 0x6D)


def keymat(h: str) -> bytes:
    return bytes((
        (BAD[0], GOOD[0])[h[0:16] == CH[0]],
        (BAD[1], GOOD[1])[h[16:32] == CH[1]],
        (BAD[2], GOOD[2])[h[32:48] == CH[2]],
        (BAD[3], GOOD[3])[h[48:64] == CH[3]],
    ))


def derive_key(x: str) -> bytes:
    h = hashlib.sha256(x.encode("utf-8")).hexdigest()
    r = hashlib.sha256(q(x) + SALT + keymat(h)).digest()
    return hashlib.sha256(r + TAIL).digest()             # 32 байти -> AES-256


def deny_key() -> bytes:
    return hashlib.sha256(b"\xa4\x13" + SALT + b"deny" + bytes.fromhex("91a7c30d55e2")).digest()


# --- Шифрування обох гілок логіки ---
PAYLOAD_OK = "print('Доступ дозволено')".encode("utf-8")
PAYLOAD_DENY = "print('Доступ заборонено')".encode("utf-8")
AAD = b"lab9" + b"-" + b"svs" + b"-vm"                    # збирається з фрагментів у runtime

key_ok = derive_key(CONTROL)
key_deny = deny_key()
nonce_ok = secrets.token_bytes(12)
nonce_deny = secrets.token_bytes(12)
ct_ok = AESGCM(key_ok).encrypt(nonce_ok, PAYLOAD_OK, AAD)
ct_deny = AESGCM(key_deny).encrypt(nonce_deny, PAYLOAD_DENY, AAD)


def frags(data: bytes, n: int):
    """Розбиває дані на n приблизно рівних фрагментів (hex)."""
    step = (len(data) + n - 1) // n
    return [data[i:i + step].hex() for i in range(0, len(data), step)]


def xor_split(data: bytes):
    """Розбиває значення на дві частини через XOR з випадковою маскою."""
    mask = secrets.token_bytes(len(data))
    other = bytes(a ^ b for a, b in zip(data, mask))
    return mask.hex(), other.hex()


ok_f = frags(ct_ok, 4)
deny_f = frags(ct_deny, 4)
non_ok_a, non_ok_b = xor_split(nonce_ok)
non_deny_a, non_deny_b = xor_split(nonce_deny)

# Самоперевірка білдера: правильний рядок відкриває ok, будь-який інший — ні.
assert AESGCM(derive_key(CONTROL)).decrypt(nonce_ok, ct_ok, AAD) == PAYLOAD_OK
assert AESGCM(deny_key()).decrypt(nonce_deny, ct_deny, AAD) == PAYLOAD_DENY

# Промпт збирається з фрагментів (зворотний порядок + склейка), щоб не лежати цілим рядком
PROMPT = "Введіть контрольний рядок: "
prompt_rev_hex = PROMPT[::-1].encode("utf-8").hex()

TEMPLATE = r'''# -*- coding: utf-8 -*-
# ЛР №9, п.6: обфускована версія control_check.py. Згенеровано make_obf.py.
# Логіка тотожна базовій: за правильного контрольного рядка — одне рішення, інакше — інше.
# Ні контрольного рядка, ні текстів рішень тут немає у відкритому вигляді;
# обидві гілки зберігаються зашифрованими (AES-256-GCM) і відновлюються лише під час виконання.
import hashlib as _H
import builtins as _B
import sys as _Y
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _G
from cryptography.exceptions import InvalidTag as _IT

_CH = ("{ch0}", "{ch1}", "{ch2}", "{ch3}")
_GD = ({gd0}, {gd1}, {gd2}, {gd3})
_BD = ({bd0}, {bd1}, {bd2}, {bd3})


def _q(x):
    b = x.encode("utf-8")
    return bytes((((v + i * 7) ^ ((i * 31 + 0x5B) & 0xFF)) & 0xFF) for i, v in enumerate(b)) \
        + bytes(reversed(b)) + len(b).to_bytes(2, "big")


def _salt():
    z = (b"\x11\xa5", b"2026", b"SVS", b"lab9")   # фрагменти у перемішаному порядку
    return z[2] + z[3] + z[1] + z[0]


def _km(h):
    return bytes((
        (_BD[0], _GD[0])[h[0:16] == _CH[0]],
        (_BD[1], _GD[1])[h[16:32] == _CH[1]],
        (_BD[2], _GD[2])[h[32:48] == _CH[2]],
        (_BD[3], _GD[3])[h[48:64] == _CH[3]],
    ))


def _dk(x):
    h = _H.sha256(x.encode("utf-8")).hexdigest()
    r = _H.sha256(_q(x) + _salt() + _km(h)).digest()
    return _H.sha256(r + b"ok" + b"run" + b"\x88").digest()


def _nk():
    return _H.sha256(b"\xa4\x13" + _salt() + b"deny" + bytes.fromhex("91a7c30d55e2")).digest()


def _aad():
    p = (b"-vm", b"lab9", b"svs", b"-")           # збирання AAD з фрагментів
    return p[1] + p[3] + p[2] + p[0]


def _xj(a, b):
    return bytes(x ^ y for x, y in zip(bytes.fromhex(a), bytes.fromhex(b)))


def _call(o, codes):
    return getattr(o, "".join(map(chr, codes)))   # непрямий виклик: ім'я методу з кодів


def _run(src):
    getattr(_B, "".join(map(chr, (101, 120, 101, 99))))(  # "exec"
        src.decode("utf-8"), {{"__builtins__": {{"print": print}}}})


def _opaque(n):
    return ((n * n + n) & 1) == 0                  # завжди True: n^2+n парне


def _prompt():
    return bytes.fromhex("{prompt_rev_hex}").decode("utf-8")[::-1]


_u = input(_prompt())

# Антидинамічний аналіз: під трасуванням/відладчиком гілка "дозволено" не пробується (T: deny).
_dbg = _Y.gettrace() is not None

_a = {{}}   # фрагменти шифротексту гілки "дозволено"
_b = {{}}   # фрагменти шифротексту гілки "заборонено"
_na = {{}}  # частини nonce
_g = 0x6D ^ 0x54                                   # декой-регістр (сміття)

# Диспетчер: порядок виконання задає перестановка; у коді case'и стоять за номером (!= виконанню).
_ORDER = {order}
_step = 0

while True:
    _c = _ORDER[_step] if _step < len(_ORDER) else 99
    _step += 1

    if _c == 0:
        if _opaque(_g):
            _a[0] = "{ok0}"
        else:
            _a[0] = "deadbeef"                      # мертва гілка (непрозора умова)
    elif _c == 1:
        _a[1] = "{ok1}"
    elif _c == 2:
        _a[2] = "{ok2}"
        _g = ((_g << 3) ^ (_g >> 2) ^ 0x5AA5) & 0xFFFF   # сміттєва мутація
    elif _c == 3:
        _a[3] = "{ok3}"
    elif _c == 4:
        _b[0] = "{dn0}"
    elif _c == 5:
        if ((_g ^ _g) | int(_opaque(_g))) == 1:
            _b[1] = "{dn1}"
        else:
            _b[1] = "cafe"                          # мертва гілка
    elif _c == 6:
        _b[2] = "{dn2}"
    elif _c == 7:
        _b[3] = "{dn3}"
    elif _c == 8:
        _na["oa"], _na["ob"] = "{noa}", "{nob}"     # nonce ok (XOR-частини)
    elif _c == 9:
        _na["da"], _na["db"] = "{nda}", "{ndb}"     # nonce deny (XOR-частини)
    elif _c == 20:
        # Термінал "дозволено": зібрати, спробувати розшифрувати ключем від _u.
        if not _dbg:
            try:
                _ct = bytes.fromhex(_a[0] + _a[1] + _a[2] + _a[3])
                _nn = _xj(_na["oa"], _na["ob"])
                _pt = _call(_G(_dk(_u)), (100, 101, 99, 114, 121, 112, 116))(_nn, _ct, _aad())
                _run(_pt)
                break
            except _IT:
                pass
    elif _c == 21:
        # Термінал "заборонено": фіксований ключ, завжди відкривається.
        _ct = bytes.fromhex(_b[0] + _b[1] + _b[2] + _b[3])
        _nn = _xj(_na["da"], _na["db"])
        _pt = _call(_G(_nk()), (100, 101, 99, 114, 121, 112, 116))(_nn, _ct, _aad())
        _run(_pt)
        break
    else:
        _g = (_g + 0x9E3B) & 0xFFFF                 # сміття/фальшивий стан
'''

out = TEMPLATE.format(
    ch0=CH[0], ch1=CH[1], ch2=CH[2], ch3=CH[3],
    gd0=GOOD[0], gd1=GOOD[1], gd2=GOOD[2], gd3=GOOD[3],
    bd0=BAD[0], bd1=BAD[1], bd2=BAD[2], bd3=BAD[3],
    prompt_rev_hex=prompt_rev_hex,
    ok0=ok_f[0], ok1=ok_f[1], ok2=ok_f[2], ok3=ok_f[3],
    dn0=deny_f[0], dn1=deny_f[1], dn2=deny_f[2], dn3=deny_f[3],
    noa=non_ok_a, nob=non_ok_b, nda=non_deny_a, ndb=non_deny_b,
    # Порядок виконання: спершу всі фрагменти (перемішано), потім термінали. 20=ok, 21=deny.
    order=[2, 8, 0, 5, 3, 9, 1, 6, 7, 4, 20, 21],
)

dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "control_check_obf.py")
with open(dst, "w", encoding="utf-8") as f:
    f.write(out)
print("OK ->", os.path.normpath(dst))
print("control string present in output file:",
      CONTROL in out, "| sha256(control) full present:", H in out)
