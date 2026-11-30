"""Проверки разбора журнала, правил, конфиденциальности и запуска."""

import io
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

from diagnosis import BOOT, POWER, REQUEST, analyze, find_episodes, pick_candidates
from evtx_reader import EVENT_NS, JournalError, parse_xml, read_evtx
from reboot_check import main, read_time, read_zone, select_episode
from report import render_report

FIXTURES = Path(__file__).with_name("fixtures")
PROJECT = FIXTURES.parent.parent
WHEA = "Microsoft-Windows-WHEA-Logger"
CLIENT_ZONE = read_zone("+02:00")
INCIDENT = datetime(2026, 11, 20, 15, 45, tzinfo=UTC)


def make_event(
    record: int, provider: str, event_id: int, time: str,
    fields: dict[str, str] | None = None, message: str = "",
) -> ET.Element:
    event = ET.Element(EVENT_NS + "Event")
    system = ET.SubElement(event, EVENT_NS + "System")
    ET.SubElement(system, EVENT_NS + "Provider", Name=provider)
    ET.SubElement(system, EVENT_NS + "TimeCreated", SystemTime=f"2026-11-20T{time}Z")
    for name, value in {"EventID": str(event_id), "EventRecordID": str(record), "Channel": "System",
                        "Computer": "PRIVATE-PC"}.items():
        ET.SubElement(system, EVENT_NS + name).text = value
    ET.SubElement(system, EVENT_NS + "Security", UserID="S-1-5-21-12345")
    data = ET.SubElement(event, EVENT_NS + "EventData")
    for name, value in (fields or {}).items():
        ET.SubElement(data, EVENT_NS + "Data", Name=name).text = value
    ET.SubElement(event, EVENT_NS + "Message").text = message
    return event


def xml_bytes(*events: ET.Element) -> bytes:
    root = ET.Element("Events")
    root.extend(events)
    return ET.tostring(root, encoding="utf-8")


def make_request(record: int = 1, time: str = "15:43:00", message: str = "") -> ET.Element:
    fields = {"param1": r"C:\Windows\System32\shutdown.exe (PRIVATE-PC)",
              "param2": "PRIVATE-PC", "param3": "Ремонт PRIVATE-USER",
              "param4": "0x80020010", "param5": "restart", "param7": r"PRIVATE-PC\PRIVATE-USER"}
    return make_event(record, "USER32", 1074, time, fields, message)


def make_restart(record: int = 2, time: str = "15:46:00") -> ET.Element:
    return make_event(record, "Microsoft-Windows-Kernel-General", BOOT[1], time)


def make_power(record: int = 3, time: str = "15:46:01", code: str = "0") -> ET.Element:
    return make_event(record, "Microsoft-Windows-Kernel-Power", 41, time, {"BugcheckCode": code})


class DiagnosisTests(unittest.TestCase):
    def report(self, *events: ET.Element, candidate: int = 0, after: int = 10) -> str:
        journal = parse_xml(io.BytesIO(xml_bytes(*events)))
        choices = pick_candidates(find_episodes(journal), INCIDENT, 15, after)
        diagnosis = analyze(journal, choices[candidate] if choices else None, INCIDENT, 15, after)
        return render_report(diagnosis, CLIENT_ZONE)

    def test_clean_restart(self) -> None:
        report = self.report(make_request(),
                             make_event(2, "Microsoft-Windows-Kernel-General", 13, "15:44:00"),
                             make_restart(3))
        self.assertIn("подтверждает штатное завершение и последующий запуск", report)
        self.assertIn("shutdown.exe", report)
        self.assertIn("0x80020010", report)
        self.assertIn("EventID 1074 · RecordID 1", report)
        self.assertIn("до сбоя", report)
        self.assertIn("приоритет высокий", report)

    def test_request_only(self) -> None:
        report = self.report(make_request())
        self.assertIn("Зафиксирован запрос", report)
        self.assertIn("Штатное завершение по доступным записям не подтверждено", report)
        self.assertIn("граница неизвестна", report)

    def test_only_unexpected_records(self) -> None:
        report = self.report(make_power(1), make_event(2, "EventLog", 6008, "15:46:04"))
        self.assertIn("Нештатное завершение подтверждено. Причину по этому журналу определить нельзя", report)
        self.assertIn("Точный момент сбоя неизвестен", report)
        self.assertIn("BugcheckCode 0", report)
        self.assertNotIn("приоритет", report)
        self.assertNotIn("БП", report)

    def test_request_then_unexpected(self) -> None:
        report = self.report(make_request(), make_restart(), make_power())
        self.assertIn("Нештатное завершение подтверждено", report)
        self.assertIn("зарегистрирован запрос", report)
        self.assertNotIn("подтверждает штатное завершение", report)

    def test_bugcheck_decimal(self) -> None:
        report = self.report(make_restart(), make_power(code="159"))
        self.assertIn("BugcheckCode 0x9F", report)
        self.assertIn("Windows зафиксировала системный сбой — приоритет высокий", report)
        self.assertIn("нужен анализ дампа", report)
        self.assertNotIn("виновен", report)

    def test_delayed_wer_report_stays_with_same_boot(self) -> None:
        report = self.report(make_restart(1), make_power(2, code="0"),
                             make_event(3, "BugCheck", 1001, "15:52:00", {"param1": "0x00000124"}))
        self.assertIn("Windows зафиксировала системный сбой — приоритет высокий", report)
        self.assertIn("BugcheckCode 0x124", report)

    def test_shutdown_record_before_request_cannot_confirm_it(self) -> None:
        report = self.report(make_event(1, "EventLog", 6006, "15:42:00"),
                             make_request(2), make_restart(3))
        self.assertIn("Штатное завершение по доступным записям не подтверждено", report)

    def test_wer_and_personal_data(self) -> None:
        fields = {"param1": "0x0000009f (0x3, 0x0, 0x0, 0x0)",
                  "param2": r"C:\Users\PRIVATE-USER\PRIVATE-DUMP.dmp", "param3": "PRIVATE-ID"}
        report = self.report(make_request(), make_restart(),
                             make_event(3, "Microsoft-Windows-WER-SystemErrorReporting", 1001, "15:46:02", fields))
        self.assertIn("Windows зафиксировала системный сбой — приоритет высокий", report)
        self.assertIn(r"[папка]\[файл].dmp", report)
        for private in ("PRIVATE", "S-1-5-21-12345", r"C:\Users"):
            self.assertNotIn(private, report)

    def test_dump_error_and_power_button(self) -> None:
        fields = {"BugcheckCode": "0", "PowerButtonTimestamp": "131728546170882432"}
        report = self.report(make_restart(1), make_event(2, "volmgr", 46, "15:46:01"),
                             make_event(3, "Microsoft-Windows-Kernel-Power", 41, "15:46:02", fields))
        self.assertIn("Ошибка инициализации записи дампа", report)
        self.assertIn("возможное удержание кнопки питания", report)
        self.assertIn("системный сбой всё ещё возможен", report)
        self.assertIn("Проверьте, есть ли читаемый дамп", report)

    def test_whea_near_and_old(self) -> None:
        fields = {"ErrorSource": "4", "ErrorType": "9", "VendorID": "0x8086"}
        old = make_event(1, WHEA, 17, "15:32:00", fields)
        near = make_event(2, WHEA, 17, "15:43:30", fields)
        repeat = make_event(3, WHEA, 17, "15:44:00", fields)
        report = self.report(old, near, repeat, make_restart(4), make_power(5))
        self.assertIn("Серия исправленных аппаратных ошибок WHEA — приоритет средний", report)
        self.assertIn("VendorID=0x8086", report)
        self.assertIn("не определяет виновную деталь", report)
        without_series = self.report(old, make_restart(2), make_power())
        self.assertIn("Исправленная аппаратная ошибка WHEA", without_series)
        self.assertNotIn("WHEA — приоритет", without_series)

    def test_fatal_whea_is_distinct_from_corrected(self) -> None:
        report = self.report(make_event(1, WHEA, 18, "15:44:00"), make_restart(), make_power())
        self.assertIn("Неисправленная аппаратная ошибка WHEA", report)
        self.assertIn("Аппаратная ошибка по WHEA — приоритет средний", report)

    def test_nearby_episodes_and_post_start_disk(self) -> None:
        events = (
            make_restart(1, "15:45:20"), make_power(2, "15:45:22"),
            make_event(3, "disk", 153, "15:45:40"),
            make_event(4, "DistributedCOM", 10016, "15:45:44"),
            make_restart(5, "15:46:50"), make_power(6, "15:46:52", "159"),
        )
        first = self.report(*events)
        second = self.report(*events, candidate=1)
        self.assertIn("после запуска · 2026-11-20 17:45:40+02:00 · disk", first)
        self.assertNotIn("Сбой обмена", first)
        self.assertNotIn("0x9F", first)
        self.assertNotIn("DistributedCOM", first)
        self.assertIn("0x9F", second)
        self.assertNotIn("· disk", second)

    def test_storage_and_display_require_provider_and_context(self) -> None:
        report = self.report(make_event(1, "disk", 153, "15:44:30"),
                             make_event(2, "Display", 4101, "15:44:40"),
                             make_event(3, "OtherProvider", 41, "15:44:50"), make_restart(4))
        self.assertIn("Сбой обмена с накопителем или контроллером — приоритет слабый", report)
        self.assertIn("Видеодрайвер был сброшен и восстановился", report)
        self.assertNotIn("Нештатное завершение подтверждено", report)
        self.assertNotIn("OtherProvider", report)

    def test_thermal_report_is_tied_to_start(self) -> None:
        report = self.report(make_restart(1),
                             make_event(2, "Microsoft-Windows-Kernel-Power", 86, "15:46:04"))
        self.assertIn("выключение по критическому термособытию", report)
        self.assertIn("Критическое термособытие — приоритет средний", report)

    def test_localized_messages_do_not_change_report(self) -> None:
        self.assertEqual(self.report(make_request(message="The system is shutting down")),
                         self.report(make_request(message="Выполняется завершение работы")))

    def test_expand_window_for_delayed_restart(self) -> None:
        events = (make_restart(1, "16:15:00"), make_power(2, "16:15:01"))
        self.assertIn("эпизод выключения или перезапуска не установлен", self.report(*events))
        self.assertIn("Нештатное завершение подтверждено", self.report(*events, after=35))

    def test_clock_change_keeps_record_order(self) -> None:
        report = self.report(make_event(1, "EventLog", 6013, "15:48:30"),
                             make_restart(), make_power(),
                             make_event(4, "Microsoft-Windows-Kernel-General", 1, "15:46:02"))
        self.assertIn("Временные отметки идут назад", report)
        self.assertIn("В журнале есть запись о переводе часов", report)
        self.assertIn("Нештатное завершение подтверждено", report)

    def test_partial_log_and_empty_log(self) -> None:
        empty = self.report()
        self.assertIn("нет доступных записей канала System", empty)
        report = self.report(make_request(), make_event(3, "EventLog", 6006, "15:44:30"), make_restart(4))
        self.assertIn("Журнал покрывает только часть указанного окна", report)
        self.assertIn("В RecordID есть пропуски", report)
        self.assertNotIn("подтверждает штатное завершение", report)
        self.assertIn("Журнал не покрывает указанное окно", self.report(make_restart(1, "18:00:00")))


class InputTests(unittest.TestCase):
    def test_client_zone_controls_utc_and_report(self) -> None:
        utc_time, zone = read_time("2026-11-20 17:45", CLIENT_ZONE)
        self.assertEqual(utc_time, INCIDENT)
        other_offset, _ = read_time("2026-11-20 17:45-05:00", None)
        self.assertEqual(other_offset.hour, 22)
        self.assertEqual(str(zone), "UTC+02:00")
        with self.assertRaisesRegex(ValueError, "обязательно"):
            read_time("2026-11-20 17:45", None)
        with self.assertRaises(ValueError):
            read_time("2026-11-20 17:45+01:99", None)

    def test_unknown_time_requires_selection_even_with_one_episode(self) -> None:
        events = tuple(make_restart(index, f"15:{index * 5:02}:00") for index in range(1, 8))
        journal = parse_xml(io.BytesIO(xml_bytes(*events)))
        choices = pick_candidates(find_episodes(journal), None, 15, 10)
        self.assertEqual([item.anchor.record_id for item in choices], [7, 6, 5, 4, 3])
        screen = io.StringIO()
        with patch("builtins.input", return_value="1") as prompt, redirect_stdout(screen):
            self.assertEqual(select_episode(choices[:1], None, UTC, None), choices[0])
        prompt.assert_called_once()
        self.assertIn("Выберите нужный", screen.getvalue())

    def test_native_arguments_and_utf16_xml(self) -> None:
        def emulate_wevtutil(
            command: list[str], *, stdout: BinaryIO, stderr: int, timeout: int,
            check: bool, shell: bool = False,
        ) -> subprocess.CompletedProcess[bytes]:
            self.assertEqual(command[1:4], ["qe", str(path.resolve()), "/lf:true"])
            self.assertIn("/f:xml", command)
            self.assertFalse(shell)
            self.assertFalse(check)
            self.assertEqual(stderr, subprocess.PIPE)
            self.assertGreater(timeout, 0)
            xml = xml_bytes(make_request(), make_restart(), make_power())
            stdout.write(xml.decode("utf-8").encode("utf-16-le"))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Журнал клиента.evtx"
            path.touch()
            with patch("evtx_reader.subprocess.run", side_effect=emulate_wevtutil):
                journal = read_evtx(path)
        self.assertEqual([event.key for event in journal.events], [REQUEST, BOOT, POWER])
        event = journal.events[0]
        self.assertEqual(event.channel, "System")
        self.assertEqual(event.field("param4"), "0x80020010")
        self.assertIn("Нештатное завершение подтверждено",
                      render_report(analyze(journal, find_episodes(journal)[0], INCIDENT), CLIENT_ZONE))

    def test_truncated_xml_never_leaks_partial_diagnosis(self) -> None:
        with (FIXTURES / "truncated.xml").open("rb") as source:
            with self.assertRaisesRegex(JournalError, "обрезан"):
                parse_xml(source)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.txt"
            with patch("reboot_check.DEMO", FIXTURES / "truncated.xml"), redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--demo", "--report", str(path)]), 2)
            report = path.read_text(encoding="utf-8")
        self.assertIn("повреждён, пуст или обрезан", report)
        self.assertNotIn("Windows зафиксировала системный сбой", report)

    def test_wevtutil_timeout_discards_partial_output(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "system.evtx"
            path.touch()
            with patch("evtx_reader.subprocess.run", side_effect=subprocess.TimeoutExpired("wevtutil", 120)):
                with self.assertRaisesRegex(JournalError, "Неполный вывод отброшен"):
                    read_evtx(path)

    def test_wevtutil_access_denied_report(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "system.evtx"
            path.touch()
            report = Path(folder) / "report.txt"
            result = subprocess.CompletedProcess([], 5, stderr=b"Access is denied.")
            with patch("evtx_reader.subprocess.run", return_value=result), redirect_stdout(io.StringIO()):
                args = ["--file", str(path), "--time", "2026-11-20 15:45Z", "--report", str(report)]
                self.assertEqual(main(args), 2)
            self.assertIn("Windows отказала в доступе (код 5)", report.read_text(encoding="utf-8"))

    def test_cli_demo_matches_utf8_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "отчёт.txt"
            result = subprocess.run([sys.executable, "-X", "utf8", "-B", str(PROJECT / "reboot_check.py"),
                                     "--demo", "--report", str(path)],
                                    capture_output=True, encoding="utf-8", check=True)
            self.assertEqual(result.stdout, path.read_text(encoding="utf-8"))
        self.assertIn("BugcheckCode 0x9F", result.stdout)
        self.assertIn(r"[папка]\MEMORY.DMP", result.stdout)

    def test_interactive_input_selects_episode_and_saves_report(self) -> None:
        events = xml_bytes(make_restart(1), make_power(2, code="159"))
        journal = parse_xml(io.BytesIO(events))
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.txt"
            commands = ["Журнал клиента System.evtx", "", "+02:00", "1"]
            with (patch("reboot_check.read_evtx", return_value=journal),
                  patch("builtins.input", side_effect=commands), redirect_stdout(io.StringIO()) as screen):
                self.assertEqual(main(["--report", str(report)]), 0)
            self.assertIn("BugcheckCode 0x9F", report.read_text(encoding="utf-8"))
            self.assertIn("Выберите нужный", screen.getvalue())
            self.assertIn("17:46:00+02:00", screen.getvalue())

    def test_output_cannot_overwrite_evtx(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "system.evtx"
            path.write_bytes(b"original")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--file", str(path), "--time", "2026-11-20 15:45Z",
                                       "--report", str(path)]), 2)
            self.assertEqual(path.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
