"""ЛР №9, п.7 — повторний аналіз: порівняння складності статичного та динамічного
аналізу базової (control_check.py) та обфускованої (control_check_obf.py) версій.

Запуск: python analyze.py   (друкує звіт, що зберігається у analysis_output.txt)
"""
import builtins
import io
import re
import runpy
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "control_check.py")
OBF = os.path.join(HERE, "control_check_obf.py")
CONTROL = "2026_kbzi-23-1_Kaliy_Kostia_варіант:6_"
SECRETS = [CONTROL, "Доступ дозволено", "Доступ заборонено"]


def banner(t):
    print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)


def static_scan(path, label):
    src = open(path, encoding="utf-8").read()
    print(f"\n[{label}] {os.path.basename(path)} — {len(src)} байт, "
          f"{src.count(chr(10)) + 1} рядків")
    for needle in SECRETS:
        print(f"  містить {needle!r:40}: "
              f"{'ТАК (видно статично)' if needle in src else 'ні'}")
    # Повний SHA-256 контрольного рядка у файлі?
    import hashlib
    full = hashlib.sha256(CONTROL.encode()).hexdigest()
    print(f"  повний sha256(control) у файлі            : "
          f"{'ТАК' if full in src else 'ні (лише розбиті блоки)'}")


def run_with_input(path, text, tracer=None):
    """Запускає програму, підставляючи ввід; опційно під трасуванням (імітація відладчика)."""
    out = io.StringIO()
    old_in, old_out = builtins.input, sys.stdout
    builtins.input = lambda *a, **k: text
    sys.stdout = out
    if tracer is not None:
        sys.settrace(tracer)
    try:
        runpy.run_path(path, run_name="__main__")
    finally:
        if tracer is not None:
            sys.settrace(None)
        builtins.input, sys.stdout = old_in, old_out
    return out.getvalue().strip().splitlines()[-1].strip()


def _noop_tracer(frame, event, arg):
    return _noop_tracer  # мінімальний відладчик: лише вмикає трасування (sys.gettrace() != None)


banner("1. СТАТИЧНИЙ АНАЛІЗ: пошук секрету та повідомлень у вихідному тексті")
static_scan(BASE, "БАЗОВА")
static_scan(os.path.normpath(OBF), "ОБФУСКОВАНА")

banner("2. ФУНКЦІОНАЛЬНА ТОТОЖНІСТЬ (без відладчика)")
for path, label in ((BASE, "БАЗОВА"), (os.path.normpath(OBF), "ОБФУСКОВАНА")):
    ok = run_with_input(path, CONTROL)
    bad = run_with_input(path, "hacker")
    print(f"  [{label:11}] правильний -> {ok!r:20} | неправильний -> {bad!r}")

banner("3. ДИНАМІЧНИЙ АНАЛІЗ: правильний ввід ПІД ТРАСУВАННЯМ (sys.settrace)")
print("  Імітуємо покрокову відладку. Очікування: обфускована версія виявляє")
print("  трасування і не відкриває гілку 'дозволено'.")
for path, label in ((BASE, "БАЗОВА"), (os.path.normpath(OBF), "ОБФУСКОВАНА")):
    traced = run_with_input(path, CONTROL, tracer=_noop_tracer)
    print(f"  [{label:11}] правильний ввід + відладчик -> {traced!r}")

banner("4. СТРУКТУРА БАЙТ-КОДУ (верхній рівень модуля)")
import dis
for path, label in ((BASE, "БАЗОВА"), (os.path.normpath(OBF), "ОБФУСКОВАНА")):
    src = open(path, encoding="utf-8").read()
    code = compile(src, path, "exec")
    n_consts_str = sum(1 for c in code.co_consts if isinstance(c, str))
    print(f"  [{label:11}] рядкових констант на рівні модуля: {n_consts_str}; "
          f"гілок if/elif/case у джерелі: {len(re.findall(r'\b(if|elif|case|match)\b', src))}")
