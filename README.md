# Практическое задание №5. Моделирование угроз (Threat Modeling)

Дисциплина «Обеспечение информационной безопасности бизнес-процессов», ДВФУ, 38.03.05 «Бизнес-информатика».

Бизнес-процесс: **оформление и оплата заказа в интернет-магазине**. Модель угроз описана кодом на Python
(подход Threat Modeling as Code) с помощью [OWASP pytm](https://github.com/OWASP/pytm), угрозы найдены
автоматически и разобраны по методологии STRIDE с точки зрения источников и мотивации нарушителей.

![DFD с окраской по уровню риска](output/dfd_colormap.png)

## Структура репозитория

| Путь | Что внутри |
|:--|:--|
| `order_process_model.py` | модель: 7 компонентов, 4 границы доверия, 8 потоков данных, защитные меры AS-IS |
| `templates/report_template.md` | шаблон отчёта pytm на русском |
| `run_all.py` | полный прогон: DFD, отчёт, JSON, таблица угроз |
| `build_threat_table.py` | сопоставление угроз pytm со STRIDE, сборка таблицы анализа |
| `output/report.md`, `output/report.html` | отчёт pytm: 155 угроз с описанием и мерами защиты |
| `output/dfd*.png` | диаграммы потоков данных (обычная, горизонтальная, с окраской по риску) |
| `output/threats.json` | все найденные угрозы в машиночитаемом виде |
| `output/stride_summary.md` | распределение угроз по STRIDE и элементам модели |
| `threat_table.md`, `threat_table.xlsx` | **таблица анализа 12 угроз**: источник, мотивация, бизнес-последствие, риск, контрмера |
| `docs/conclusion.md` | письменный вывод (рефлексия) |
| `docs/discussion.md` | ответы на вопросы общей дискуссии |

## Как запустить

Нужны Python 3.11+ (этого требует текущая версия pytm) и [Graphviz](https://graphviz.org/download/) (команда `dot`).

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run_all.py
```

Отдельные команды pytm:

```bash
python order_process_model.py --dfd | dot -Tpng -o output/dfd.png
python order_process_model.py --report templates/report_template.md > output/report.md
python order_process_model.py --json output/threats.json
python order_process_model.py --list        # все правила угроз pytm
```

В версии pytm 1.4 защитные меры задаются через `element.controls` (например, `web_app.controls.isHardened = False`),
а не напрямую через атрибут элемента, как в примере из задания.

## Модель

| Компонент | Тип pytm | Граница доверия |
|:--|:--|:--|
| Клиент (браузер) | Actor | Интернет |
| Веб-приложение (Frontend) | Server | DMZ |
| API-шлюз | Server | Внутренняя сеть |
| Сервис заказов | Server | Внутренняя сеть |
| БД заказов (персональные данные) | Datastore (SQL) | Внутренняя сеть |
| Хранилище сессий (Redis) | Datastore | Внутренняя сеть |
| Платёжный шлюз (внешний) | Server, вне области анализа | Внешний платёжный шлюз |

Кроме потоков из задания добавлены ответ веб-приложения клиенту и уведомление (webhook) от платёжного шлюза
о статусе оплаты: именно на нём возникает одна из самых опасных угроз – поддельное «оплачено».
Допущения о стеке (нет PHP, LDAP, SOAP/XML, Windows) исключают 16 неприменимых угроз, которые pytm иначе выдаёт как шум.

## Результаты

pytm нашёл **155 угроз**: Tampering – 54, Information Disclosure – 54, Spoofing – 27, Elevation of Privilege – 10,
Denial of Service – 8, Repudiation – 2. В таблицу анализа отобраны 12 угроз из всех шести категорий STRIDE.

Самые высокие риски (вероятность × ущерб):

| № | Угроза | Риск | Контрмера |
|:-:|:--|:-:|:--|
| 9 | DDoS на API-шлюз, оформление заказов недоступно | 16 | anti-DDoS у провайдера, rate limiting |
| 2 | Поддельное уведомление об оплате, товар уходит без денег | 15 | проверка подписи и сверка статуса через API шлюза |
| 3 | SQL-инъекция через параметры заказа | 15 | параметризованные запросы, WAF |
| 6 | Утечка персональных данных из БД заказов | 15 | шифрование канала и БД, DLP |

Полная таблица: [threat_table.md](threat_table.md).
