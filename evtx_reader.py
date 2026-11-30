"""Чтение локального журнала System, сохранённого EVTX и XML-событий."""

import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
READ_TIMEOUT_SECONDS = 120
ACCESS_DENIED = 5
LIVE_RECORD_LIMIT = 30_000
XML_ARGS = ("/f:xml", "/e:Events", "/uni:true")


class JournalError(Exception):
    """Журнал нельзя использовать для диагностики."""


@dataclass(frozen=True)
class Event:
    provider: str
    event_id: int
    record_id: int
    time: datetime
    channel: str
    fields: tuple[tuple[str, str], ...]

    @property
    def key(self) -> tuple[str, int]:
        return self.provider.casefold(), self.event_id

    def field(self, *names: str) -> str:
        wanted = {name.casefold() for name in names}
        return next((value for name, value in self.fields
                     if name.casefold() in wanted and value), "")


@dataclass(frozen=True)
class Journal:
    events: tuple[Event, ...]
    warnings: tuple[str, ...] = ()


def read_event(element: ET.Element) -> Event:
    ns = EVENT_NS if element.tag.startswith(EVENT_NS) else ""
    system = element.find(f"{ns}System")
    if system is None:
        raise ValueError
    provider = system.find(f"{ns}Provider")
    created = system.find(f"{ns}TimeCreated")
    if provider is None or created is None:
        raise ValueError
    time = datetime.fromisoformat(created.attrib["SystemTime"])
    channel = system.findtext(f"{ns}Channel", "")
    name = provider.attrib["Name"]
    if time.utcoffset() is None or not name or not channel:
        raise ValueError
    event_data = element.find(f"{ns}EventData")
    fields = tuple(
        (item.get("Name") or (f"#{index}" if item.tag == f"{ns}Data" else item.tag.rsplit("}", 1)[-1]),
         "".join(item.itertext()))
        for index, item in enumerate(event_data if event_data is not None else (), 1)
    )
    return Event(name, int(system.findtext(f"{ns}EventID", "")),
                 int(system.findtext(f"{ns}EventRecordID", "")),
                 time.astimezone(UTC), channel, fields)


def parse_xml(source: BinaryIO) -> Journal:
    events: list[Event] = []
    has_skipped = False
    try:
        stream = iter(ET.iterparse(source, events=("start", "end")))
        _, root = next(stream)
        if root.tag not in {"Events", "Event", EVENT_NS + "Event"}:
            raise JournalError("Неожиданная структура XML журнала.")
        for action, element in stream:
            if action != "end" or element.tag not in {"Event", EVENT_NS + "Event"}:
                continue
            try:
                event = read_event(element)
            except (ValueError, KeyError, OverflowError):
                has_skipped = True
            else:
                if event.channel.casefold() == "system":
                    events.append(event)
            root.clear()
    except (ET.ParseError, StopIteration) as error:
        raise JournalError("Вывод XML повреждён, пуст или обрезан. Диагноз по нему невозможен.") from error
    events.sort(key=lambda event: event.record_id)
    if any(one.record_id == two.record_id for one, two in zip(events, events[1:])):
        raise JournalError("Найдены дубликаты RecordID. Порядок загрузок установить нельзя.")
    warnings = ("Часть записей не разобрана. Журнал неполный.",) if has_skipped else ()
    if any(two.record_id - one.record_id > 1 for one, two in zip(events, events[1:])):
        warnings += ("В RecordID есть пропуски. Журнал может быть неполным.",)
    return Journal(tuple(events), warnings)


def get_wevtutil() -> str:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return str(system_root / "System32" / "wevtutil.exe")


def read_evtx(path: Path) -> Journal:
    if not path.is_file():
        raise JournalError("Файл EVTX не найден или недоступен.")
    command = [get_wevtutil(), "qe", str(path.resolve()), "/lf:true", *XML_ARGS]
    return run_query(command, "EVTX")


def read_system() -> Journal:
    command = [get_wevtutil(), "qe", "System", "/rd:true",
               f"/c:{LIVE_RECORD_LIMIT + 1}", *XML_ARGS]
    journal = run_query(command, "журнал «Система»", is_live=True)
    if len(journal.events) <= LIVE_RECORD_LIMIT:
        return journal
    warning = f"Прочитаны последние {LIVE_RECORD_LIMIT:,} записей журнала.".replace(",", " ")
    return Journal(journal.events[-LIVE_RECORD_LIMIT:], (*journal.warnings, warning))


def run_query(command: list[str], source: str, *, is_live: bool = False) -> Journal:
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if is_live and os.name == "nt" else {}
    try:
        with tempfile.TemporaryFile() as output:
            result = subprocess.run(command, stdout=output, stderr=subprocess.PIPE,
                                    timeout=READ_TIMEOUT_SECONDS, check=False, **options)
            if result.returncode == ACCESS_DENIED:
                raise JournalError(f"wevtutil не прочитал {source}. Windows отказала в доступе (код 5).")
            if result.returncode:
                code = result.returncode
                raise JournalError(
                    f"wevtutil не прочитал {source} (код {code}). "
                    "Возможны повреждение файла или ограничение доступа."
                )
            output.seek(0)
            if not output.read(1):
                return Journal(())
            output.seek(0)
            journal = parse_xml(output)
            if result.stderr and result.stderr.strip(b"\0\r\n\t \xff\xfe"):
                warning = "wevtutil сообщил о проблеме чтения. Вывод может быть неполным."
                return replace(journal, warnings=(*journal.warnings, warning))
            return journal
    except subprocess.TimeoutExpired as error:
        raise JournalError(f"Истекло время чтения. Источник: {source}. Неполный вывод отброшен.") from error
    except FileNotFoundError as error:
        raise JournalError("Встроенная программа wevtutil не найдена. Нужна Windows.") from error
    except OSError as error:
        raise JournalError("Не удалось запустить wevtutil или получить его вывод.") from error
