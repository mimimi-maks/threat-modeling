#!/usr/bin/env python3
"""Сборка таблицы анализа угроз из результатов pytm.

1. Читает output/threats.json (результат `order_process_model.py --json`).
2. Относит каждую найденную угрозу к категории STRIDE (pytm сам этого не делает).
3. Проверяет, что все отобранные для таблицы угрозы реально найдены pytm.
4. Пишет threat_table.md, threat_table.xlsx и output/stride_summary.md.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

ROOT = Path(__file__).parent
FINDINGS = ROOT / "output" / "threats.json"

# Основная категория STRIDE для каждого правила pytm (по смыслу шаблона CAPEC)
STRIDE_MAP = {
    "S": ["AA01", "AA02", "AA03", "AC05", "AC11", "AC16", "AC17", "AC19",
          "CR01", "CR03", "CR04"],
    "T": ["AA04", "CR06", "CR08", "DE02", "INP03", "INP05", "INP08", "INP09",
          "INP10", "INP14", "INP16", "INP17", "INP21", "INP28", "INP29",
          "INP36", "INP37", "SC02", "SC03", "SC04", "SC05", "AC08"],
    "R": ["DE04"],
    "I": ["CR05", "DE01", "DE03", "DR01", "DS01", "DS03", "DS04", "DS05",
          "DS06", "HA01", "HA03", "INP11", "INP18", "AC09"],
    "D": ["DO01", "DO02", "INP19", "INP22", "INP34"],
    "E": ["AC01", "AC06", "AC07"],
}
STRIDE_NAMES = {
    "S": "Spoofing", "T": "Tampering", "R": "Repudiation",
    "I": "Information Disclosure", "D": "Denial of Service",
    "E": "Elevation of Privilege",
}
SID_TO_STRIDE = {sid: cat for cat, sids in STRIDE_MAP.items() for sid in sids}

# Отобранные угрозы: (pytm SID, элемент модели) + бизнес-интерпретация.
# В – вероятность, У – ущерб (1–5), риск = В × У.
THREATS = [
    dict(n=1, sid="CR01", target="HTTP-запрос (поиск, корзина)",
         element="Веб-приложение (поток 1)",
         desc="Перехват и повторное использование cookie сессии: cookie не шифруются, MFA нет",
         source="Внешний целенаправленный (мошенник)",
         motive="Финансовая выгода: заказы и списание бонусов с чужого аккаунта",
         impact="Несанкционированные покупки, компенсации клиентам, жалобы и отток",
         measure="Cookie с флагами Secure, HttpOnly, SameSite; MFA при входе и смене адреса доставки",
         p=4, u=3),
    dict(n=2, sid="CR06", target="Уведомление о статусе платежа",
         element="Поток 8 «Уведомление о статусе платежа»",
         desc="Поддельное уведомление «оплачено» от имени платёжного шлюза: подпись не проверяется",
         source="Внешний целенаправленный (мошенник)",
         motive="Финансовая выгода: получить товар без оплаты",
         impact="Отгрузка неоплаченных заказов, прямые потери товара и выручки",
         measure="Проверка HMAC-подписи уведомления и сверка статуса через API шлюза перед отгрузкой",
         p=3, u=5,
         # pytm относит CR06 к подмене канала (T), но по сути нарушитель выдаёт себя
         # за платёжный шлюз: источник уведомления не аутентифицируется -> Spoofing
         stride="S"),
    dict(n=3, sid="INP05", target="API-шлюз",
         element="API-шлюз",
         desc="SQL-инъекция через параметры заказа: изменение цены, статуса, выполнение команд",
         source="Внешний целенаправленный (хакер)",
         motive="Финансовая выгода, проверка своих сил",
         impact="Искажение заказов и цен, остановка продаж, утечка базы",
         measure="Параметризованные запросы (ORM), WAF перед API-шлюзом",
         p=3, u=5),
    dict(n=4, sid="AA04", target="Сервис заказов",
         element="Сервис заказов",
         desc="Подмена цены и скидки в запросе из браузера: сервис доверяет данным клиента",
         source="Внешний нецеленаправленный (покупатель-оппортунист)",
         motive="Финансовая выгода, любопытство",
         impact="Продажи ниже себестоимости, споры при отмене заказов",
         measure="Пересчёт цены и скидки на сервере по каталогу, цена от клиента игнорируется",
         p=4, u=3),
    dict(n=5, sid="DE04", target="БД заказов (персональные данные)",
         element="БД заказов",
         desc="Изменение или удаление журналов аудита: нельзя доказать, кто изменил заказ или оформил возврат",
         source="Внутренний (администратор БД, оператор)",
         motive="Финансовая выгода (фиктивные возвраты), месть при увольнении",
         impact="Невозможно расследовать инцидент и доказать позицию в споре с клиентом или банком",
         measure="Журналы в SIEM с защитой от изменения; администратор БД не управляет журналами",
         p=2, u=4),
    dict(n=6, sid="DR01", target="Запись/чтение заказа",
         element="БД заказов (поток 6)",
         desc="Утечка персональных данных: канал SQL не шифруется, БД не зашифрована",
         source="Внешний целенаправленный / инсайдер",
         motive="Финансовая выгода: продажа базы клиентов",
         impact="Штраф по ст. 13.11 КоАП до 15 млн руб., при повторе оборотный; потеря доверия",
         measure="TLS до БД, шифрование диска и полей с ПДн, DLP-контроль выгрузок",
         p=3, u=5),
    dict(n=7, sid="DS06", target="Проверка сессии",
         element="Хранилище сессий (поток 3)",
         desc="Чтение токенов сессий из Redis без аутентификации и шифрования",
         source="Внутренний (сотрудник ИТ, подрядчик) или внешний после проникновения",
         motive="Любопытство, финансовая выгода",
         impact="Массовый захват аккаунтов, принудительный выход всех клиентов",
         measure="Redis ACL и пароль, TLS, отдельный сегмент сети, короткий срок жизни сессий",
         p=2, u=4),
    dict(n=8, sid="AC09", target="Веб-приложение (Frontend)",
         element="Веб-приложение",
         desc="Автоматический сбор каталога, цен и остатков ботами",
         source="Внешний целенаправленный (конкурент)",
         motive="Конкурентная разведка",
         impact="Конкурент снижает цены на шаг ниже, магазин теряет маржу",
         measure="Ограничение частоты запросов, антибот-защита, мониторинг аномалий",
         p=4, u=2),
    dict(n=9, sid="DO01", target="API-шлюз",
         element="API-шлюз",
         desc="Перегрузка запросами (DDoS): частота запросов не ограничена",
         source="Внешний нецеленаправленный (ботнет), хактивисты",
         motive="Хулиганство, идеология, вымогательство",
         impact="Недоступность оформления заказов, упущенная выручка в распродажу",
         measure="Anti-DDoS у провайдера или CDN, rate limiting на API-шлюзе",
         p=4, u=4),
    dict(n=10, sid="DO02", target="Хранилище сессий (Redis)",
         element="Хранилище сессий",
         desc="Исчерпание памяти Redis при пиковой нагрузке или сбое",
         source="Техногенный (пиковая нагрузка, отказ оборудования)",
         motive="Нет (непреднамеренное событие)",
         impact="Массовые разлогины, брошенные корзины, жалобы",
         measure="Лимит памяти и политика вытеснения, реплика Redis, нагрузочный тест перед акциями",
         p=3, u=3),
    dict(n=11, sid="AC01", target="БД заказов (персональные данные)",
         element="БД заказов",
         desc="Злоупотребление избыточными правами: сотрудник выгружает базу и меняет статусы",
         source="Внутренний целенаправленный (сотрудник поддержки)",
         motive="Месть, финансовая выгода",
         impact="Утечка, мошеннические возвраты, ответственность по 152-ФЗ",
         measure="Ролевая модель и минимальные права, маскирование ПДн, контроль выгрузок",
         p=3, u=4),
    dict(n=12, sid="AC07", target="Веб-приложение (Frontend)",
         element="Веб-приложение",
         desc="Доступ к функциям администратора из-за неверно настроенного контроля доступа",
         source="Внешний целенаправленный (хактивист)",
         motive="Идеология: дефейс сайта, публикация данных",
         impact="Репутационный ущерб, простой сайта, утечка",
         measure="Админ-панель только через VPN с MFA, RBAC, ежегодный пентест",
         p=2, u=4),
]

COLUMNS = ["ID", "Элемент модели", "Категория STRIDE", "Описание угрозы (pytm)",
           "Вероятный источник угрозы", "Мотивация нарушителя",
           "Возможное бизнес-последствие", "В", "У", "Риск", "Контрмера"]


def level(r):
    return "высокий" if r >= 15 else "средний" if r >= 8 else "низкий"


def main():
    findings = json.loads(FINDINGS.read_text(encoding="utf-8"))["findings"]
    found = {(f["threat_id"], f["target"]) for f in findings}

    unmapped = {f["threat_id"] for f in findings} - set(SID_TO_STRIDE)
    assert not unmapped, f"нет категории STRIDE для {unmapped}"
    for t in THREATS:
        assert (t["sid"], t["target"]) in found, f"pytm не нашёл {t['sid']} для {t['target']}"
        t["stride"] = t.get("stride") or SID_TO_STRIDE[t["sid"]]
        t["risk"] = t["p"] * t["u"]

    # ---- сводка по STRIDE ----
    by_cat = Counter(SID_TO_STRIDE[f["threat_id"]] for f in findings)
    by_elem = defaultdict(Counter)
    for f in findings:
        by_elem[f["target"]][SID_TO_STRIDE[f["threat_id"]]] += 1
    lines = ["# Распределение угроз pytm по STRIDE", "",
             f"Всего угроз: {len(findings)}", "",
             "| Категория | Число угроз |", "|:--|:-:|"]
    lines += [f"| {c} – {STRIDE_NAMES[c]} | {by_cat[c]} |" for c in "STRIDE"]
    lines += ["", "## По элементам модели", "",
              "| Элемент | S | T | R | I | D | E | Всего |", "|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|"]
    for el, cnt in sorted(by_elem.items(), key=lambda kv: -sum(kv[1].values())):
        lines.append(f"| {el} | " + " | ".join(str(cnt[c]) for c in "STRIDE")
                     + f" | {sum(cnt.values())} |")
    (ROOT / "output" / "stride_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---- таблица анализа угроз (.md) ----
    md = ["# Таблица анализа угроз STRIDE", "",
          "Процесс: оформление и оплата заказа в интернет-магазине. "
          "Угрозы отобраны из отчёта pytm (`output/report.md`), "
          "в скобках указан идентификатор правила pytm. "
          "В – вероятность, У – ущерб (1–5), риск = В × У "
          "(15 и выше – высокий, 8–14 – средний, до 7 – низкий).", "",
          "| " + " | ".join(COLUMNS) + " |",
          "|" + "|".join([":-:"] + [":--"] * 6 + [":-:"] * 3 + [":--"]) + "|"]
    for t in THREATS:
        md.append("| " + " | ".join([
            str(t["n"]), t["element"], f"{STRIDE_NAMES[t['stride']]}",
            f"{t['desc']} ({t['sid']})", t["source"], t["motive"], t["impact"],
            str(t["p"]), str(t["u"]), f"{t['risk']} ({level(t['risk'])})", t["measure"],
        ]) + " |")
    cats = sorted({t["stride"] for t in THREATS}, key="STRIDE".index)
    md += ["", f"Покрыты категории STRIDE: {', '.join(cats)} ({len(cats)} из 6)."]
    (ROOT / "threat_table.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # ---- таблица анализа угроз (.xlsx) ----
    wb = Workbook()
    ws = wb.active
    ws.title = "Анализ угроз"
    ws.append(COLUMNS)
    for t in THREATS:
        ws.append([t["n"], t["element"], STRIDE_NAMES[t["stride"]],
                   f"{t['desc']} ({t['sid']})", t["source"], t["motive"], t["impact"],
                   t["p"], t["u"], None, t["measure"]])
        r = ws.max_row
        ws.cell(r, 10, f"=H{r}*I{r}")
    thin = Side(style="thin", color="999999")
    for row in ws.iter_rows():
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
            c.border = Border(top=thin, bottom=thin, left=thin, right=thin)
    for c in ws[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="DDE4EE")
        c.alignment = Alignment(wrap_text=True, horizontal="center", vertical="center")
    for col, w in zip("ABCDEFGHIJK", [5, 22, 18, 40, 28, 28, 34, 5, 5, 7, 40]):
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "A2"

    ws2 = wb.create_sheet("Сводка STRIDE")
    ws2.append(["Категория", "Число угроз pytm"])
    for c in "STRIDE":
        ws2.append([f"{c} – {STRIDE_NAMES[c]}", by_cat[c]])
    ws2.append(["Всего", f"=SUM(B2:B7)"])
    ws2.column_dimensions["A"].width = 30
    ws2.column_dimensions["B"].width = 18
    for c in ws2[1]:
        c.font = Font(bold=True)
    wb.save(ROOT / "threat_table.xlsx")

    print(f"угроз pytm: {len(findings)}; по STRIDE: {dict(by_cat)}")
    print(f"в таблице: {len(THREATS)} угроз, категории {cats}")


if __name__ == "__main__":
    main()
