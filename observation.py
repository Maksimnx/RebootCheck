"""Запись наблюдения и разбор сохранённых замеров после перезапуска."""

import json
import os
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import BinaryIO
from uuid import uuid4

from diagnosis import BUGCHECK, POWER, THERMAL, UNEXPECTED, Episode, analyze_system, find_episodes, get_bugcheck
from evtx_reader import Event as JournalEvent, Journal
from report import cite
from sensor_reader import POLL_SECONDS, Readings, SensorReader, Temperature, parse_readings

TAIL_RECORDS = 120
TAIL_TIME = timedelta(minutes=1)
BOOT_MATCH_TIME = timedelta(hours=12)
NEAR_LIMIT = 5
MIN_RISE = 8


class ObservationBusy(OSError):
    """Наблюдение уже идёт в другом экземпляре."""


@dataclass(frozen=True)
class Sample:
    at: datetime
    readings: Readings


@dataclass(frozen=True)
class Observation:
    started: datetime
    samples: tuple[Sample, ...]
    stopped: datetime | None
    is_incomplete: bool
    clock_changed: bool


def get_observation_folder() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise OSError("Windows не указала папку для локальных данных.")
    return Path(local_app_data) / "MAKSer" / "RebootCheck" / "Observations"


def append_record(output: BinaryIO, kind: str, **values: object) -> None:
    record = {"kind": kind, "at": datetime.now(UTC).isoformat(), **values}
    line = json.dumps(record, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    output.write((line + "\n").encode("utf-8"))
    output.flush()
    os.fsync(output.fileno())


@contextmanager
def lock_observation(folder: Path) -> Iterator[None]:
    folder.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        yield
        return
    import msvcrt

    with (folder / "observation.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            raise ObservationBusy("Наблюдение уже запущено в другом окне.") from error
        yield


def observe(
    folder: Path, stop: Event, on_started: Callable[[], None],
    sensor_factory: Callable[[], SensorReader] = SensorReader, interval: float = POLL_SECONDS,
) -> None:
    """Записывает старт и первый замер перед запуском фоновых датчиков."""
    with lock_observation(folder):
        with (folder / f"{uuid4().hex}.jsonl").open("xb") as output:
            append_record(output, "start", version=1)
            sensors = sensor_factory()
            try:
                append_record(output, "sample", **asdict(sensors.read()))
                on_started()
                sensors.start()
                while not stop.wait(interval):
                    append_record(output, "sample", **asdict(sensors.read()))
                append_record(output, "stop")
            finally:
                sensors.close()


def read_record(line: bytes) -> tuple[str, datetime, dict[str, object]]:
    if not line.endswith(b"\n"):
        raise ValueError("Незаконченная запись.")
    data = json.loads(line)
    if not isinstance(data, dict) or not isinstance(data.get("at"), str):
        raise ValueError("Некорректная запись.")
    at = datetime.fromisoformat(data["at"])
    kind = data.get("kind")
    if kind not in ("start", "sample", "stop") or at.tzinfo is None:
        raise ValueError("Неизвестный тип записи или время.")
    return kind, at.astimezone(UTC), data


def load_observation(path: Path) -> Observation:
    with path.open("rb") as source:
        try:
            kind, started, data = read_record(source.readline())
            if kind != "start" or data.get("version") != 1:
                raise ValueError("Неизвестная версия журнала.")
        except (ValueError, OverflowError) as error:
            raise OSError("Не удалось прочитать начало сеанса наблюдения.") from error
        tail: deque[Sample] = deque(maxlen=TAIL_RECORDS)
        stopped = None
        incomplete = False
        clock_changed = False
        previous = started
        for line in source:
            try:
                kind, at, data = read_record(line)
            except (ValueError, OverflowError):
                incomplete = True
                continue
            clock_changed |= at < previous
            previous = at
            if kind == "sample" and stopped is None:
                tail.append(Sample(at, parse_readings(data)))
            elif kind == "stop" and stopped is None:
                stopped = at
            else:
                incomplete = True
    return Observation(started, tuple(tail), stopped, incomplete, clock_changed)


def load_latest(folder: Path) -> Observation | None:
    if not folder.exists():
        return None
    def creation_time(path: Path) -> int:
        stat = path.stat()
        return getattr(stat, "st_birthtime_ns", stat.st_ctime_ns)

    paths = folder.glob("*.jsonl")
    newest = max(paths, key=creation_time, default=None)
    return load_observation(newest) if newest is not None else None


def find_related_boot(journal: Journal, observation: Observation) -> Episode | None:
    if observation.stopped is not None or observation.clock_changed or not observation.samples:
        return None
    last = observation.samples[-1].at
    candidates = (item for item in find_episodes(journal)
                  if item.is_boot and last < item.anchor.time <= last + BOOT_MATCH_TIME)
    return min(candidates, default=None, key=lambda item: (item.anchor.time, item.anchor.record_id))


def format_time(at: datetime) -> str:
    return at.astimezone().isoformat(sep=" ", timespec="seconds")


def describe_temperatures(samples: tuple[Sample, ...]) -> tuple[list[str], list[str]]:
    groups: dict[tuple[str, int, str], list[tuple[datetime, Temperature]]] = defaultdict(list)
    for sample in samples:
        for reading in sample.readings.temperatures:
            groups[(reading.component, reading.index, reading.source)].append((sample.at, reading))
    labels = {"cpu": "CPU", "gpu": "GPU", "zone": "Зона ACPI"}
    sources = {"wmi": "WMI", "nvml": "NVIDIA", "acpi": "Windows",
               "wmi-nvidia": "NVIDIA WMI", "wmi-amd": "AMD WMI", "wmi-intel": "Intel WMI"}
    lines, near_limit = [], []
    for component in labels:
        if not any(key[0] == component for key in groups) and component != "zone":
            lines.append(f"- {labels[component]} — температура недоступна в последних замерах.")
    for (component, index, source), values in sorted(groups.items()):
        at, last = values[-1]
        label = f"{labels[component]} {index + 1} ({sources[source]})"
        maximum = max(reading.celsius for _, reading in values)
        trend = last.celsius - values[0][1].celsius
        line = f"- {label} — последний замер {last.celsius:g} °C, максимум {maximum:g} °C. {format_time(at)}."
        if trend >= MIN_RISE:
            line += f" За доступные замеры температура выросла на {trend:g} °C."
        if last.limit is not None:
            line += f" Порог отключения от источника {last.limit:g} °C."
        if last.limit is not None and len(values) > 1 and samples[-1].at - at <= timedelta(seconds=6):
            if all(reading.limit == last.limit and reading.celsius >= last.limit - NEAR_LIMIT
                   for _, reading in values[-2:]):
                near_limit.append(label)
        lines.append(line)
    return lines, near_limit


def describe_load(samples: tuple[Sample, ...], field: str, label: str) -> str:
    values = [(sample.at, value) for sample in samples
              if (value := getattr(sample.readings, field)) is not None]
    if not values:
        return f"- Нагрузка {label} — недоступна."
    at, last = values[-1]
    peak = max(value for _, value in values)
    return f"- Нагрузка {label} — последний замер {last:g} %, максимум {peak:g} %. {format_time(at)}."


def choose_conclusion(
    observation: Observation, events: tuple[JournalEvent, ...], near_limit: list[str],
    is_running: bool,
) -> tuple[str, str]:
    keys = {event.key for event in events}
    if is_running:
        return "Наблюдение ещё идёт.", "Оставьте программу открытой, чтобы запись продолжалась."
    if observation.stopped is not None:
        return "Наблюдение остановлено штатно.", "Показания относятся к работе ПК до остановки записи."
    if THERMAL in keys:
        return ("Windows зарегистрировала критическое термособытие при выключении.",
                "Начните с проверки охлаждения. Сопоставьте термособытие с доступными датчиками.")
    if any(event.key in BUGCHECK or get_bugcheck(event) for event in events):
        return "Windows зафиксировала системный сбой.", "Первым делом проверьте дамп и код сбоя."
    if near_limit:
        sensors = ", ".join(near_limit)
        return (f"Датчики у порога отключения перед концом записи — {sensors}. Причина пока не установлена.",
                "Проверьте охлаждение этого узла и сопоставьте показания с повторным эпизодом.")
    if keys & {POWER, UNEXPECTED}:
        return ("Windows подтвердила нештатное завершение. Причина неизвестна.",
                "Уточните, погас ли экран сразу или завис. В первом случае начните с внешней цепи питания, "
                "во втором проверьте возможность записи дампа.")
    return ("Запись оборвалась. Причину по доступным данным определить нельзя.",
            "Уточните, пришлось ли заново включать ПК, и сверьте время с журналом «Система».")


def render_observation(
    observation: Observation, journal: Journal, error: str = "", is_running: bool = False,
) -> str:
    episode = None if is_running else find_related_boot(journal, observation)
    diagnosis = analyze_system(journal, episode) if episode else None
    events = tuple(item.event for item in diagnosis.evidence) if diagnosis else ()
    last = observation.samples[-1].at if observation.samples else None
    tail = tuple(sample for sample in observation.samples if last and last - TAIL_TIME <= sample.at <= last)
    temperatures, near_limit = describe_temperatures(tail)
    summary, first_check = choose_conclusion(observation, events,
                                             [] if observation.clock_changed else near_limit, is_running)
    lines = ["Результат наблюдения", "", summary, "", "Что проверить первым", first_check,
             "", f"Начало наблюдения — {format_time(observation.started)}."]
    if last:
        lines.append(f"Последний сохранённый замер — {format_time(last)}.")
    else:
        lines.append("Замеры не успели сохраниться.")
    if observation.stopped:
        lines.append(f"Остановка записи — {format_time(observation.stopped)}.")
    if not is_running and observation.stopped is None:
        lines.append("Точный момент отключения по времени последнего замера неизвестен.")
    if episode:
        lines.append(f"Ближайшая последующая загрузка — {format_time(episode.anchor.time)}.")
        for event in events:
            if event.key in {POWER, UNEXPECTED, THERMAL} | BUGCHECK:
                lines.append(f"- {cite(event, event.time.astimezone().tzinfo or UTC)}")
    elif not is_running and observation.stopped is None:
        lines.append(error or "Сопоставить конец записи с последующей загрузкой не удалось.")
    lines += ["", "Показания за последнюю минуту записи",
              describe_load(tail, "cpu_load", "CPU"), describe_load(tail, "gpu_load", "GPU"), *temperatures]
    if any(reading.component == "zone" for sample in tail for reading in sample.readings.temperatures):
        lines.append("Зона ACPI относится к системе охлаждения. Её привязка к CPU или GPU неизвестна.")
    if observation.is_incomplete:
        lines.append("Часть файла наблюдения повреждена. Использованы сохранившиеся записи.")
    if observation.clock_changed:
        lines.append("Системные часы шли назад. Привязка к загрузке ненадёжна.")
    if not is_running and observation.stopped is None:
        lines.append("Температура могла измениться после последнего замера. Питание здесь не измеряется.")
    return "\n".join(lines) + "\n"
