"""Офлайн-диагностика причины перезапуска по сохранённому System.evtx."""

import argparse
import os
import re
import sys
import tempfile
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from diagnosis import DEFAULT_AFTER, DEFAULT_BEFORE, Episode, analyze, find_episodes, pick_candidates, unavailable
from evtx_reader import Journal, JournalError, parse_xml, read_evtx
from report import format_candidate, render_report

DEMO = Path(__file__).with_name("tests") / "fixtures" / "demo.xml"
DEMO_TIME = "2026-11-20 17:45:00+02:00"
MAX_WINDOW_MINUTES = 7 * 24 * 60


class RussianParser(argparse.ArgumentParser):
    """Русские заголовки справки и сообщения командной строки."""

    def format_help(self) -> str:
        return (super().format_help().replace("usage:", "Использование:")
                .replace("positional arguments:", "Аргументы:").replace("options:", "Параметры:"))

    def format_usage(self) -> str:
        return super().format_usage().replace("usage:", "Использование:")

    def error(self, message: str) -> None:
        self.exit(2, f"{self.format_usage()}Проверьте параметры запуска. Справка доступна через --help.\n")


def read_int(value: str, minimum: int, maximum: int) -> int:
    if re.fullmatch(r"[0-9]{1,7}", value) and minimum <= int(value) <= maximum:
        return int(value)
    raise ValueError(f"Введите целое число от {minimum} до {maximum}.")


def read_zone(value: str) -> tzinfo:
    if value.upper() in {"UTC", "Z"}:
        return UTC
    offset = re.fullmatch(r"([+-])([0-9]{2}):([0-9]{2})", value)
    if offset and int(offset[2]) < 24 and int(offset[3]) < 60:
        minutes = int(offset[2]) * 60 + int(offset[3])
        return timezone(timedelta(minutes=-minutes if offset[1] == "-" else minutes))
    if re.fullmatch(r"[A-Za-z0-9_+/-]+", value) and "/" in value:
        try:
            return ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    raise ValueError("Укажите UTC или смещение клиента на дату сбоя, например +02:00.")


def read_time(value: str, zone: tzinfo | None) -> tuple[datetime, tzinfo]:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:\d{2})?", value):
        raise ValueError("Формат времени: ГГГГ-ММ-ДД ЧЧ:ММ[:СС][+ЧЧ:ММ].")
    if offset := re.search(r"[+-]\d{2}:\d{2}$", value):
        read_zone(offset[0])
    try:
        time = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("Проверьте дату, часы и смещение в указанном времени.") from error
    if time.tzinfo is not None:
        return time.astimezone(UTC), zone or time.tzinfo
    if zone is None:
        raise ValueError("Для времени без смещения обязательно укажите часовой пояс клиента (--tz).")
    early = time.replace(tzinfo=zone, fold=0)
    late = time.replace(tzinfo=zone, fold=1)
    if early.utcoffset() != late.utcoffset():
        raise ValueError("Местное время неоднозначно или пропущено. Укажите время с явным смещением.")
    return early.astimezone(UTC), zone


def build_parser() -> argparse.ArgumentParser:
    parser = RussianParser(description="Почему перезагрузился ПК?", add_help=False)
    parser.add_argument("-h", "--help", action="help", help="показать эту справку")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", metavar="EVTX", type=Path, help="путь к сохранённому System.evtx")
    source.add_argument("--demo", action="store_true", help="синтетический пример")
    parser.add_argument("--time", metavar="ВРЕМЯ", help="примерное время сбоя")
    parser.add_argument("--tz", metavar="ПОЯС", help="пояс клиента, UTC или смещение ±ЧЧ:ММ")
    parser.add_argument("--before", default=str(DEFAULT_BEFORE), metavar="МИН", help="минут до сбоя (15)")
    parser.add_argument("--after", default=str(DEFAULT_AFTER), metavar="МИН", help="минут после сбоя (10)")
    parser.add_argument("--episode", metavar="НОМЕР", help="номер эпизода в показанном списке")
    parser.add_argument("--report", default=Path("report.txt"), type=Path, metavar="ФАЙЛ",
                        help="путь к отчёту в UTF-8 (report.txt)")
    return parser


def prompt_zone() -> tzinfo:
    return read_zone(input("Часовой пояс клиента на дату сбоя (например, +02:00 или UTC): ").strip())


def get_input(args: argparse.Namespace) -> tuple[Path, datetime | None, tzinfo]:
    zone = read_zone(args.tz) if args.tz else None
    if args.demo:
        when, zone = read_time(args.time or DEMO_TIME, zone)
        return DEMO, when, zone
    path = args.file
    if path is None:
        raw_path = input("Путь к сохранённому System.evtx: ").strip().strip('"').strip("'")
        if not raw_path:
            raise ValueError("Укажите путь к файлу EVTX.")
        path = Path(raw_path)
    time_text = args.time
    if time_text is None and args.episode is None:
        time_text = input("Примерное время сбоя (ГГГГ-ММ-ДД ЧЧ:ММ, Enter — выбрать эпизод): ").strip()
    if not time_text:
        return path, None, zone or prompt_zone()
    if zone is None and args.time is None and not re.search(r"(?:Z|[+-]\d{2}:\d{2})$", time_text):
        zone = prompt_zone()
    when, zone = read_time(time_text, zone)
    return path, when, zone


def select_episode(
    candidates: tuple[Episode, ...], when: datetime | None, zone: tzinfo, explicit: str | None,
) -> Episode | None:
    if not candidates:
        return None
    if len(candidates) == 1 and when is not None and explicit is None:
        return candidates[0]
    if explicit is None:
        print("Эпизоды по времени записи. Выберите нужный:")
        for index, episode in enumerate(candidates, 1):
            print(f"{index}. {format_candidate(episode, zone)}")
        explicit = input("Номер эпизода: ").strip()
    return candidates[read_int(explicit, 1, len(candidates)) - 1]


def load_journal(path: Path, is_demo: bool) -> Journal:
    if not is_demo:
        return read_evtx(path)
    with path.open("rb") as source:
        return parse_xml(source)


def save_report(path: Path, report: str) -> None:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8",
                                         newline="\n", delete=False) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(report)
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        before = read_int(args.before, 0, MAX_WINDOW_MINUTES)
        after = read_int(args.after, 0, MAX_WINDOW_MINUTES)
        path, when, zone = get_input(args)
        if path.resolve() == args.report.resolve() or (path.exists() and args.report.exists()
                                                       and path.samefile(args.report)):
            raise ValueError("Выберите путь к отчёту, отличный от пути к журналу.")
        exit_code = 0
        try:
            journal = load_journal(path, args.demo)
        except JournalError as error:
            diagnosis = unavailable(Journal(()), str(error))
            exit_code = 2
        else:
            candidates = pick_candidates(find_episodes(journal), when, before, after)
            episode = select_episode(candidates, when, zone, args.episode)
            diagnosis = analyze(journal, episode, when, before, after)
        report = render_report(diagnosis, zone)
        print(report, end="")
        save_report(args.report, report)
        return exit_code
    except (EOFError, KeyboardInterrupt):
        print("\nВвод прерван. Для повторяемого запуска укажите параметры в командной строке.", file=sys.stderr)
    except (ValueError, OverflowError) as error:
        message = str(error) if isinstance(error, ValueError) else "Дата за пределами допустимого диапазона."
        print(f"Ошибка: {message}", file=sys.stderr)
    except OSError:
        print("Ошибка при чтении примера или сохранении отчёта. Проверьте доступ к файлам.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty():
            stream.reconfigure(encoding="utf-8")
    sys.exit(main())
