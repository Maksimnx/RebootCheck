"""Формирование отчёта без вывода персональных полей журнала."""

import re
from datetime import datetime, tzinfo
from pathlib import PureWindowsPath

from diagnosis import (
    BOOT, BOOT_VERSION, BUGCHECK, CLOCK, DISPLAY, DUMP_ERROR, POWER, REQUEST,
    SERVICE_START, SHUTDOWN, STORAGE, THERMAL, UNEXPECTED, WHEA_CORRECTED,
    WHEA_FATAL, Diagnosis, Episode, Evidence, get_bugcheck,
)
from evtx_reader import Event

SYSTEM_PROCESSES = {
    "explorer.exe", "lsass.exe", "msiexec.exe", "shutdown.exe", "svchost.exe",
    "systemsettings.exe", "tiworker.exe", "trustedinstaller.exe", "usoclient.exe",
    "wininit.exe", "winlogon.exe", "wmiprvse.exe",
}
WHEA_FIELDS = (
    "ErrorSource", "ErrorType", "ApicId", "MCABank", "MciStat", "TransactionType",
    "MemoryHierarchyLvl", "Bus", "Device", "Function", "VendorID", "DeviceID",
    "Segment", "PortType", "Length",
)
SHORT_TIMELINE = 9
FACT_LIMIT = 8


def format_time(time: datetime, zone: tzinfo) -> str:
    return time.astimezone(zone).isoformat(sep=" ", timespec="seconds")


def cite(event: Event, zone: tzinfo) -> str:
    return (f"{format_time(event.time, zone)} · {event.provider} · "
            f"EventID {event.event_id} · RecordID {event.record_id}")


def get_safe_number(value: str) -> str:
    if re.fullmatch(r"(?:[0-9]{1,20}|0[xX][0-9A-Fa-f]{1,16})", value.strip()):
        return value.strip()
    return ""


def describe_request(event: Event) -> str:
    process = event.field("ProcessName", "param1", "#1").split(" (", 1)[0].strip(' "')
    name = PureWindowsPath(process).name.casefold()
    details = []
    if process:
        details.append(f"процесс {name if name in SYSTEM_PROCESSES else '[скрыт]'}")
    reason = event.field("ReasonCode", "param4", "#4")
    if safe_reason := get_safe_number(reason):
        details.append(f"код причины {safe_reason}")
    elif event.field("Reason", "param3", "#3"):
        details.append("описание причины скрыто")
    action = event.field("ShutdownType", "param5", "#5").strip().casefold()
    if action in {"restart", "перезапуск", "перезагрузка"}:
        details.append("тип: перезапуск")
    elif action in {"shutdown", "power off", "выключение", "завершение работы"}:
        details.append("тип: выключение")
    suffix = f" ({', '.join(details)})" if details else ""
    return f"Запрос на выключение или перезапуск{suffix}."


def describe_crash(event: Event) -> str:
    code = get_bugcheck(event)
    code_text = f" BugcheckCode 0x{code:X}." if code else ""
    if event.key in BUGCHECK:
        dump_path = event.field("DumpPath", "DumpFile", "param2", "#2").strip()
        dump_text = ""
        if dump_path.casefold().endswith(".dmp"):
            name = PureWindowsPath(dump_path).name
            safe_name = "MEMORY.DMP" if name.casefold() == "memory.dmp" else "[файл].dmp"
            dump_text = f" Путь к дампу: [папка]\\{safe_name}."
        return f"Отчёт Windows о системном сбое.{code_text}{dump_text}"
    if event.field("BugcheckCode").strip() == "0":
        code_text = " BugcheckCode 0, системный сбой всё ещё возможен."
    button = get_safe_number(event.field("PowerButtonTimestamp"))
    button_text = ""
    if button and int(button, 16 if button.lower().startswith("0x") else 10):
        button_text = " Ненулевой PowerButtonTimestamp указывает на возможное удержание кнопки питания."
    return f"Windows выявила предыдущее нештатное завершение при загрузке.{code_text}{button_text}"


def describe(event: Event) -> str:
    key = event.key
    if key == REQUEST:
        return describe_request(event)
    if key == POWER or key in BUGCHECK:
        return describe_crash(event)
    if key in WHEA_CORRECTED | WHEA_FATAL:
        severity = "Исправленная" if key in WHEA_CORRECTED else "Неисправленная"
        fields = [f"{name}={value}" for name in WHEA_FIELDS
                  if (value := get_safe_number(event.field(name)))]
        return f"{severity} аппаратная ошибка WHEA." + (" " + ", ".join(fields) + "." if fields else "")
    if key in STORAGE:
        return "Ошибка накопителя, контроллера или файловой системы."
    if key in DUMP_ERROR:
        step = "инициализации записи дампа" if event.event_id == 46 else "создания дампа"
        return f"Ошибка {step}."
    if key in SHUTDOWN:
        return "Есть запись о завершении работы Windows или остановке службы журнала."
    descriptions = {
        BOOT: "Зарегистрирован запуск Windows.",
        BOOT_VERSION: "Windows записала сведения о версии при запуске.",
        SERVICE_START: "Запустилась служба журнала событий.",
        UNEXPECTED: "EventLog обнаружил предыдущее неожиданное выключение.",
        DISPLAY: "Видеодрайвер был сброшен и восстановился.",
        CLOCK: "Windows зарегистрировала изменение системного времени.",
        THERMAL: "Windows зарегистрировала предыдущее выключение по критической температуре.",
    }
    return descriptions[key]


def format_candidate(episode: Episode, zone: tzinfo) -> str:
    label = "Запуск Windows" if episode.has_kernel_boundary else "Признак запуска"
    if not episode.is_boot:
        label = "Запрос выключения или перезапуска"
    return f"{label} · {cite(episode.anchor, zone)}"


def select_rows(diagnosis: Diagnosis, limit: int) -> tuple[Evidence, ...]:
    support = {event.record_id for item in diagnosis.hypotheses for event in item.support}
    core = {BOOT, REQUEST, POWER, UNEXPECTED, THERMAL} | BUGCHECK | DUMP_ERROR
    ordered = sorted(
        diagnosis.evidence,
        key=lambda item: (item.event.key in core, item.event.record_id in support, item.event.record_id),
        reverse=True,
    )[:limit]
    return tuple(sorted(ordered, key=lambda item: item.event.record_id))


def render_facts(diagnosis: Diagnosis, zone: tzinfo) -> list[str]:
    facts = []
    if any(item.event.key in {POWER, UNEXPECTED, THERMAL} | BUGCHECK for item in diagnosis.evidence):
        facts.append("- Точный момент сбоя неизвестен. Время ниже относится к записи события.")
    for item in select_rows(diagnosis, FACT_LIMIT):
        event = item.event
        facts.append(f"- {describe(event)} [{item.phase} · {cite(event, zone)}]")
    if not facts:
        facts.append("- Подтверждающих записей в доступной части окна нет.")
    return facts


def render_report(diagnosis: Diagnosis, zone: tzinfo) -> str:
    lines = ["Почему перезагрузился ПК?", "", " ".join(diagnosis.summary), "",
             f"Часовой пояс клиента: {zone}."]
    if diagnosis.window:
        start, end = diagnosis.window
        lines.append(f"Окно: {format_time(start, zone)} — {format_time(end, zone)}.")
    lines += ["", "Что известно", *render_facts(diagnosis, zone)]
    lines.extend(f"- {warning}" for warning in diagnosis.warnings)
    lines += ["", "Наиболее вероятные версии"]
    for item in diagnosis.hypotheses:
        support = ", ".join(f"{event.provider} {event.event_id} (RecordID {event.record_id})"
                            for event in item.support)
        lines.extend([f"- {item.title} — приоритет {item.priority}.",
                      f"  За: {support}.", f"  Ограничение: {item.limitation}"])
    if not diagnosis.hypotheses:
        lines.append("- В журнале нет достаточных оснований для выбора причины.")
    lines += ["", "Что проверить первым", diagnosis.first_check, "", "Таймлайн"]
    lines.extend(f"- {item.phase} · {cite(item.event, zone)}"
                 for item in select_rows(diagnosis, SHORT_TIMELINE))
    if not diagnosis.evidence:
        lines.append("- Граница неизвестна.")
    return "\n".join(lines) + "\n"
