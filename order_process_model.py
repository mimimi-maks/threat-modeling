#!/usr/bin/env python3
"""Модель угроз бизнес-процесса «Оформление и оплата заказа в интернет-магазине».

Практическое задание №5 по дисциплине «Обеспечение информационной безопасности
бизнес-процессов». Подход Threat Modeling as Code, библиотека OWASP pytm.

Запуск:
    python order_process_model.py --dfd | dot -Tpng -o output/dfd.png
    python order_process_model.py --report templates/report_template.md > output/report.md
    python order_process_model.py --json output/threats.json

Значения защитных мер (controls) описывают состояние AS-IS: что в магазине
уже сделано, а чего нет. Именно отсутствующие меры порождают угрозы STRIDE.
"""

from pytm import (
    TM,
    Actor,
    Assumption,
    Boundary,
    Classification,
    Data,
    Dataflow,
    Datastore,
    DatastoreType,
    Server,
    TLSVersion,
)

tm = TM("Модель угроз: оформление и оплата заказа в интернет-магазине")
tm.description = (
    "Упрощённая архитектура процесса онлайн-покупки: клиент через браузер "
    "выбирает товары, оформляет заказ и оплачивает его через внешний "
    "платёжный шлюз. Персональные данные и история покупок хранятся в БД "
    "заказов, сессии пользователей – в Redis."
)
tm.isOrdered = True
tm.mergeResponses = True
tm.assumptions = [
    "Данные платёжных карт вводятся на стороне платёжного шлюза, магазин их не хранит",
    "Инфраструктура размещена в собственном ЦОД, не в публичном облаке",
    "Состояние защитных мер описано на момент до внедрения контрмер (AS-IS)",
]

# ---------------------------------------------------------------------------
# Границы доверия
# ---------------------------------------------------------------------------
internet = Boundary("Интернет (недоверенная зона)")
dmz = Boundary("DMZ")
internal_net = Boundary("Внутренняя сеть")
external_payment = Boundary("Внешний платёжный шлюз")

# ---------------------------------------------------------------------------
# Допущения о стеке технологий: исключают угрозы, неприменимые к магазину
# (иначе pytm выдаёт «шум» – PHP, LDAP, SOAP/XML, реестр Windows)
# ---------------------------------------------------------------------------
def stack_assumptions():
    return [
        Assumption("Сервисы написаны не на PHP", exclude=["INP16"]),
        Assumption("LDAP-каталог не используется", exclude=["INP09"]),
        Assumption(
            "Обмен только в JSON, XML и SOAP не используются",
            exclude=["INP19", "INP21", "INP22", "INP34"],
        ),
        Assumption("Серверы на Linux, реестра Windows нет", exclude=["AC08"]),
    ]


# ---------------------------------------------------------------------------
# Акторы и компоненты
# ---------------------------------------------------------------------------
customer = Actor("Клиент (браузер)")
customer.inBoundary = internet
customer.description = "Покупатель, работающий через веб-браузер"

web_app = Server("Веб-приложение (Frontend)")
web_app.inBoundary = dmz
web_app.OS = "Linux"
web_app.assumptions = stack_assumptions()
web_app.description = "Публичный сервер, принимает запросы клиентов"
web_app.usesSessionTokens = True
web_app.usesCache = True
web_app.controls.isHardened = False
web_app.controls.sanitizesInput = False
web_app.controls.validatesInput = True
web_app.controls.encodesOutput = True
web_app.controls.implementsCSRFToken = False
web_app.controls.usesStrongSessionIdentifiers = True
web_app.controls.encryptsCookies = False
web_app.controls.usesMFA = False
web_app.controls.handlesResourceConsumption = False
web_app.controls.isResilient = False

api_gateway = Server("API-шлюз")
api_gateway.inBoundary = internal_net
api_gateway.OS = "Linux"
api_gateway.assumptions = stack_assumptions()
api_gateway.description = "Точка входа для бизнес-логики"
api_gateway.controls.authenticatesSource = True
api_gateway.controls.authorizesSource = False
api_gateway.controls.hasAccessControl = True
api_gateway.controls.checksInputBounds = False
api_gateway.controls.handlesResourceConsumption = False
api_gateway.controls.isResilient = False

order_service = Server("Сервис заказов")
order_service.inBoundary = internal_net
order_service.OS = "Linux"
order_service.assumptions = stack_assumptions()
order_service.description = "Внутренний сервис обработки корзины и заказов"
order_service.controls.validatesInput = True
order_service.controls.usesParameterizedInput = False
order_service.controls.implementsPOLP = False
order_service.controls.tracksExecutionFlow = False
order_service.controls.handlesCrashes = False

payment_gateway = Server("Платёжный шлюз (внешний)")
payment_gateway.inBoundary = external_payment
payment_gateway.description = "Сервис стороннего платёжного провайдера"
payment_gateway.inScope = False  # чужая система, но потоки к ней анализируются

order_db = Datastore("БД заказов (персональные данные)")
order_db.inBoundary = internal_net
order_db.OS = "Linux"
order_db.type = DatastoreType.SQL
order_db.storesPII = True
order_db.storesSensitiveData = True
order_db.maxClassification = Classification.SENSITIVE
order_db.controls.isEncryptedAtRest = False
order_db.controls.isHardened = False
order_db.controls.hasAccessControl = True
order_db.controls.implementsPOLP = False

session_store = Datastore("Хранилище сессий (Redis)")
session_store.inBoundary = internal_net
session_store.OS = "Linux"
session_store.description = "Кэш сессий для аутентификации"
session_store.maxClassification = Classification.SECRET
session_store.controls.isEncryptedAtRest = False
session_store.controls.hasAccessControl = False
session_store.controls.encryptsSessionData = False

# ---------------------------------------------------------------------------
# Данные
# ---------------------------------------------------------------------------
cart_data = Data(
    "Запросы клиента: поиск, корзина, оформление",
    description="Состав корзины, адрес доставки, контакты покупателя",
    classification=Classification.RESTRICTED,
)
session_token = Data(
    "Идентификатор сессии",
    description="Cookie сессии, по нему клиент аутентифицируется",
    classification=Classification.SECRET,
)
order_data = Data(
    "Данные заказа и персональные данные",
    description="ФИО, телефон, адрес, состав и сумма заказа (152-ФЗ)",
    classification=Classification.SENSITIVE,
)
payment_request = Data(
    "Запрос на оплату",
    description="Номер заказа, сумма, ссылка возврата; данных карт нет",
    classification=Classification.RESTRICTED,
)
payment_status = Data(
    "Статус платежа",
    description="Уведомление шлюза об успешной или неуспешной оплате",
    classification=Classification.RESTRICTED,
)

# ---------------------------------------------------------------------------
# Потоки данных
# ---------------------------------------------------------------------------
f1 = Dataflow(customer, web_app, "HTTP-запрос (поиск, корзина)")
f1.protocol = "HTTPS"
f1.dstPort = 443
f1.tlsVersion = TLSVersion.TLSv12
f1.data = cart_data
f1.usesSessionTokens = True

f2 = Dataflow(web_app, customer, "Страница с результатом")
f2.protocol = "HTTPS"
f2.tlsVersion = TLSVersion.TLSv12
f2.responseTo = f1

f3 = Dataflow(web_app, session_store, "Проверка сессии")
f3.protocol = "Redis"
f3.dstPort = 6379
f3.data = session_token
f3.controls.isEncrypted = False
f3.controls.authenticatesSource = False

f4 = Dataflow(web_app, api_gateway, "Вызов бизнес-логики")
f4.protocol = "REST/HTTPS"
f4.dstPort = 443
f4.tlsVersion = TLSVersion.TLSv12
f4.data = cart_data
f4.controls.isEncrypted = True
f4.controls.authenticatesSource = True

f5 = Dataflow(api_gateway, order_service, "Создание заказа")
f5.protocol = "gRPC"
f5.dstPort = 50051
f5.data = order_data
f5.controls.isEncrypted = False
f5.controls.authenticatesSource = False

f6 = Dataflow(order_service, order_db, "Запись/чтение заказа")
f6.protocol = "SQL"
f6.dstPort = 5432
f6.data = order_data
f6.controls.isEncrypted = False

f7 = Dataflow(order_service, payment_gateway, "Инициирование платежа")
f7.protocol = "HTTPS"
f7.dstPort = 443
f7.tlsVersion = TLSVersion.TLSv12
f7.data = payment_request
f7.controls.isEncrypted = True
f7.controls.authenticatesDestination = True

f8 = Dataflow(payment_gateway, order_service, "Уведомление о статусе платежа")
f8.protocol = "HTTPS (webhook)"
f8.dstPort = 443
f8.data = payment_status
f8.controls.isEncrypted = True
f8.controls.authenticatesSource = False  # подпись уведомления не проверяется
f8.controls.providesIntegrity = False

if __name__ == "__main__":
    tm.process()
