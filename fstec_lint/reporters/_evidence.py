"""Read-only evidence prompts; never determines applicability or compliance."""

from __future__ import annotations

from collections.abc import Iterable

AUTH_URL = "https://protect.gost.ru/gost/details/c13fad61-77b8-4b01-95ff-29a346d3dbb9"
KZI_URL = "https://www.garant.ru/products/ipo/prime/doc/415354961/"

_AUTH_PROMPTS = {
    "S002": "Подтвердить фактические способы входа для нужных групп и действие Match/Include.",
    "S003": "Проверить фактическую политику и состояние учётных записей без передачи паролей.",
    "P001": "Проверить эффективный порядок pg_hba.conf, роль, адрес и область действия записи.",
    "P006": "Подтвердить действующий режим и типы сохранённых верификаторов без их значений.",
    "P009": "Сверить типы верификаторов и фактический метод входа без выгрузки секретов.",
    "C004": "Подтвердить назначение переменной, управление секретом и доступ; значения не нужны.",
    "D003": "Подтвердить назначение ARG и порядок обращения с секретом; значения не нужны.",
}

_KZI = {
    "source": "Информационное сообщение ФСТЭК России от 03.12.2026 № 240/92/8441",
    "source_url": KZI_URL,
    "status": "manual_evidence_required",
    "internet_interaction": "not_determined",
    "indicators": ["k31", "k32", "k36", "k42"],
    "no_interaction": (
        "Схема сети с подтверждением отсутствия физического выхода в интернет "
        "или договор (выписка) с оператором на выделенные каналы связи."
    ),
    "interaction": (
        "Для k31: перечень интерфейсов, доступных из Интернета, сведения о МЭ L3/L4 "
        "и снимки правил доступа к сервисам, доступным из Интернета, для МЭ типов А и Б. "
        "Для остальных показателей запросите материалы по Методике Кзи."
    ),
    "k32_evidence": (
        "Проверьте устройства и интерфейсы, доступные из Интернета: для критических "
        "уязвимостей, по которым обновления или меры устранения опубликованы более 30 дней "
        "назад, нужны сведения об устранении либо реализованных компенсирующих мерах."
    ),
    "shared_infrastructure": (
        "Для системы в общей инфраструктуре, не подлежащей защите по применимому "
        "законодательству РФ: для k31, k32, k36, k42 запросите сведения о МЭ L3/L4 "
        "и снимки правил МЭ типов А и Б по схеме разъяснения."
    ),
    "limitation": (
        "Межсетевой экран сам по себе не означает изоляцию. "
        "Отчёт не подтверждает показатели самостоятельно. Кзи не рассчитан."
    ),
}


def guidance(rule_ids: Iterable[str]) -> dict:
    """Return curated prompts only, with no input data or policy verdict."""
    prompts = {
        rule: _AUTH_PROMPTS[rule] for rule in sorted(set(rule_ids) & _AUTH_PROMPTS.keys())
    }
    result: dict[str, dict] = {"kzi": {**_KZI, "indicators": list(_KZI["indicators"])}}
    if prompts:
        result["authentication"] = {
            "source": "ГОСТ Р 70262.3-2026, разделы 1 и 7",
            "source_url": AUTH_URL,
            "status": "context_only",
            "rule_prompts": prompts,
            "limitation": (
                "ГОСТ описывает угрозы процессов. Находки в конфигурации не являются "
                "кодами угроз ГОСТ; фактическая схема входа и соответствие не оценены."
            ),
        }
    return result


def notes(rule_ids: Iterable[str]) -> list[str]:
    info = guidance(rule_ids)
    kzi = info["kzi"]
    lines = [
        "Кзи, сообщение ФСТЭК № 240/92/8441 (если применяется): "
        "взаимодействие с интернетом не определено. "
        + kzi["limitation"],
        "Если взаимодействия нет: " + kzi["no_interaction"],
        "Если взаимодействие есть: " + kzi["interaction"],
        "k32: " + kzi["k32_evidence"],
        kzi["shared_infrastructure"],
    ]
    if auth := info.get("authentication"):
        lines.append(f"{auth['source']}: {auth['limitation']}")
        lines.extend(f"{rule}: {prompt}" for rule, prompt in auth["rule_prompts"].items())
    return lines
