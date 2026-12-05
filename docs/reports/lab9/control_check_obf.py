# -*- coding: utf-8 -*-
# ЛР №9, п.6: обфускована версія control_check.py. Згенеровано make_obf.py.
# Логіка тотожна базовій: за правильного контрольного рядка — одне рішення, інакше — інше.
# Ні контрольного рядка, ні текстів рішень тут немає у відкритому вигляді;
# обидві гілки зберігаються зашифрованими (AES-256-GCM) і відновлюються лише під час виконання.
import hashlib as _H
import builtins as _B
import sys as _Y
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _G
from cryptography.exceptions import InvalidTag as _IT

_CH = ("a3899e2dfd41a270", "4b2b6df550f09ff4", "027f70da3204ab65", "2452247e346bc57c")
_GD = (163, 94, 31, 199)
_BD = (116, 185, 40, 109)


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
        src.decode("utf-8"), {"__builtins__": {"print": print}})


def _opaque(n):
    return ((n * n + n) & 1) == 0                  # завжди True: n^2+n парне


def _prompt():
    return bytes.fromhex("203ad0bad0bed0b4d18fd18020d0b9d0b8d0bdd18cd0bbd0bed180d182d0bdd0bed0ba20d18cd182d196d0b4d0b5d0b2d092").decode("utf-8")[::-1]


_u = input(_prompt())

# Антидинамічний аналіз: під трасуванням/відладчиком гілка "дозволено" не пробується (T: deny).
_dbg = _Y.gettrace() is not None

_a = {}   # фрагменти шифротексту гілки "дозволено"
_b = {}   # фрагменти шифротексту гілки "заборонено"
_na = {}  # частини nonce
_g = 0x6D ^ 0x54                                   # декой-регістр (сміття)

# Диспетчер: порядок виконання задає перестановка; у коді case'и стоять за номером (!= виконанню).
_ORDER = [2, 8, 0, 5, 3, 9, 1, 6, 7, 4, 20, 21]
_step = 0

while True:
    _c = _ORDER[_step] if _step < len(_ORDER) else 99
    _step += 1

    if _c == 0:
        if _opaque(_g):
            _a[0] = "f6e2d5c2d0c9024ae26fff320047"
        else:
            _a[0] = "deadbeef"                      # мертва гілка (непрозора умова)
    elif _c == 1:
        _a[1] = "fab05c292c222b6c0b2734dd1229"
    elif _c == 2:
        _a[2] = "ed7af49a38fd1a8d953a96c6f870"
        _g = ((_g << 3) ^ (_g >> 2) ^ 0x5AA5) & 0xFFFF   # сміттєва мутація
    elif _c == 3:
        _a[3] = "fa86c3ac9b75021698fb0b23fc04"
    elif _c == 4:
        _b[0] = "5b64921de272abde8fcfb3531db7cf"
    elif _c == 5:
        if ((_g ^ _g) | int(_opaque(_g))) == 1:
            _b[1] = "1e9687a937e03d015b4c3972801ac7"
        else:
            _b[1] = "cafe"                          # мертва гілка
    elif _c == 6:
        _b[2] = "6812212bc702c0043ecab3dd3e544f"
    elif _c == 7:
        _b[3] = "df1e1ac19a0cbf504712350c4c"
    elif _c == 8:
        _na["oa"], _na["ob"] = "5c0ff2e03429b56780759291", "7aad96814dfa007bebfe201a"     # nonce ok (XOR-частини)
    elif _c == 9:
        _na["da"], _na["db"] = "34d405b4784fe18df0d00782", "8b2bac16203f6dcab2d04b2e"     # nonce deny (XOR-частини)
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
