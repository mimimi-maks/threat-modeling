#!/usr/bin/env python3
"""Полный прогон: модель pytm -> DFD, отчёт, JSON -> таблица анализа угроз.

Требуется Graphviz (команда dot) в PATH. Запуск: python run_all.py
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent
OUT = ROOT / "output"
MODEL = [sys.executable, str(ROOT / "order_process_model.py")]


def run(args, stdout=None):
    subprocess.run(args, check=True, cwd=ROOT, stdout=stdout)


def dfd(name, extra=(), left_to_right=False):
    dot_text = subprocess.run(MODEL + ["--dfd", *extra], check=True, cwd=ROOT,
                              capture_output=True, text=True).stdout
    if left_to_right:  # горизонтальная раскладка удобнее для листа А4 и слайдов
        dot_text = dot_text.replace("digraph tm {", "digraph tm {\n    rankdir=LR;", 1)
    (OUT / f"{name}.dot").write_text(dot_text, encoding="utf-8")
    run(["dot", "-Tpng", "-Gdpi=150", str(OUT / f"{name}.dot"), "-o", str(OUT / f"{name}.png")])


def main():
    OUT.mkdir(exist_ok=True)
    dfd("dfd")                                   # DFD в стандартном виде pytm
    dfd("dfd_lr", left_to_right=True)            # то же, горизонтально
    dfd("dfd_colormap", ["--colormap"], left_to_right=True)  # окраска по уровню риска
    with open(OUT / "report.md", "w", encoding="utf-8") as f:
        run(MODEL + ["--report", "templates/report_template.md"], stdout=f)
    run(MODEL + ["--json", str(OUT / "threats.json")])
    run([sys.executable, str(ROOT / "build_threat_table.py")])
    print("Готово: output/, threat_table.md, threat_table.xlsx")


if __name__ == "__main__":
    main()
