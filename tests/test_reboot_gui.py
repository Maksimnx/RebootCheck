"""Проверки чтения локального журнала и работы оконного режима."""

import io
import subprocess
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from typing import BinaryIO
from unittest.mock import Mock, patch

from diagnosis import analyze_system, find_system_episodes
from evtx_reader import JournalError, parse_xml, read_system
from reboot_gui import BRAND, RebootWindow, get_local_zone, get_observation_text, preview_rows, scan_system
from test_reboot_check import make_event, make_power, make_request, make_restart, xml_bytes


class LocalJournalTests(unittest.TestCase):
    def test_live_query_limits_and_sorts_events(self) -> None:
        data = xml_bytes(make_power(3), make_restart(), make_event(1, "EventLog", 6013, "15:39:00"))

        def emulate_wevtutil(
            command: list[str], *, stdout: BinaryIO, **options: object,
        ) -> subprocess.CompletedProcess[bytes]:
            self.assertEqual(command[1:5], ["qe", "System", "/rd:true", "/c:3"])
            self.assertIn("/f:xml", command)
            self.assertNotIn("/lf:true", command)
            self.assertFalse(options.get("shell", False))
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                self.assertEqual(options["creationflags"], subprocess.CREATE_NO_WINDOW)
            stdout.write(data)
            return subprocess.CompletedProcess(command, 0)

        with (patch("evtx_reader.LIVE_RECORD_LIMIT", 2),
              patch("evtx_reader.subprocess.run", side_effect=emulate_wevtutil)):
            journal = read_system()
        self.assertEqual([event.record_id for event in journal.events], [2, 3])
        self.assertIn("Прочитаны последние 2", journal.warnings[0])

    def test_prefers_last_boot_over_newer_shutdown_request(self) -> None:
        data = xml_bytes(make_restart(1, "15:40:00"), make_power(2, "15:40:01", "159"),
                         make_restart(3, "15:46:00"), make_power(4), make_request(5, "15:48:00"))
        journal = parse_xml(io.BytesIO(data))
        episodes = find_system_episodes(journal)
        self.assertEqual([episode.anchor.record_id for episode in episodes], [3, 1])
        current = analyze_system(journal, episodes[0])
        self.assertEqual(current.summary[1], "Причину по этому журналу определить нельзя.")
        historical = analyze_system(journal, episodes[1])
        self.assertEqual(historical.hypotheses[0].priority, "высокий")

    def test_unreadable_journal_keeps_cause_unknown(self) -> None:
        with patch("reboot_gui.read_system", side_effect=JournalError("Windows отказала в доступе (код 5).")):
            scan = scan_system()
        report = analyze_system(scan.journal, None, scan.error)
        preview = "\n".join(value for _, value in preview_rows(report, get_local_zone(None)))
        self.assertEqual(scan.episodes, ())
        self.assertIn("Windows отказала в доступе", preview)
        self.assertIn("Просмотр событий", preview)
        self.assertNotIn("Нештатное завершение подтверждено", preview)

    def test_boot_only_suggests_an_action_available_in_the_window(self) -> None:
        journal = parse_xml(io.BytesIO(xml_bytes(make_restart(1))))
        result = analyze_system(journal, find_system_episodes(journal)[0])
        self.assertIn("выберите его в поле «Эпизод»", result.first_check)
        self.assertIn("Обстоятельства предыдущего выключения неизвестны", result.summary[1])

    def test_demo_has_bugcheck_without_querying_system(self) -> None:
        with patch("reboot_gui.read_system") as native_query:
            scan = scan_system(is_demo=True)
        native_query.assert_not_called()
        self.assertFalse(scan.error)
        episode = scan.episodes[0]
        report = analyze_system(scan.journal, episode)
        preview = "\n".join(value for _, value in preview_rows(report, get_local_zone(episode)))
        self.assertIn("BugcheckCode 0x9F", preview)
        self.assertNotIn("DEMO-PC", preview)


class DemoObservationTests(unittest.TestCase):
    def test_observation_controls_disabled_only_in_demo(self) -> None:
        for is_demo in (True, False):
            with (self.subTest(is_demo=is_demo), patch("reboot_gui.tk.Frame"), patch("reboot_gui.tk.Label"),
                  patch("reboot_gui.ttk.Separator"), patch("reboot_gui.ttk.Button") as button):
                window = RebootWindow.__new__(RebootWindow)
                window.root = Mock()
                window.observation_status = Mock()
                window.is_demo = is_demo
                controls = (Mock(), Mock())
                button.side_effect = controls
                window.build_observation_actions()
                self.assertEqual(button.call_count, 2)
                for control in controls:
                    if is_demo:
                        control.state.assert_called_once_with(["disabled"])
                    else:
                        control.state.assert_not_called()

    def test_demo_callbacks_do_not_open_windows_or_start_workers(self) -> None:
        window = RebootWindow.__new__(RebootWindow)
        window.is_demo = True
        window.observation_stop = None
        window.result_window = None
        window.observe_button = Mock()
        window.observation_status = Mock()
        window.root = Mock()
        with patch("reboot_gui.Thread") as thread, patch("reboot_gui.tk.Toplevel") as toplevel:
            window.toggle_observation()
            window.show_observation()
        thread.assert_not_called()
        toplevel.assert_not_called()
        window.root.after.assert_not_called()
        self.assertIsNone(window.observation_stop)
        self.assertIsNone(window.result_window)

    def test_demo_worker_does_not_resolve_storage_or_sample_sensors(self) -> None:
        window = RebootWindow.__new__(RebootWindow)
        window.is_demo = True
        window.observation_queue = Mock()
        with patch("reboot_gui.get_observation_folder") as folder, patch("reboot_gui.observe") as observe:
            window.record_observation(Mock())
        folder.assert_not_called()
        observe.assert_not_called()

    def test_demo_result_does_not_resolve_storage_or_load_sessions(self) -> None:
        with patch("reboot_gui.get_observation_folder") as folder, patch("reboot_gui.load_latest") as load:
            load.return_value = None
            text = get_observation_text(is_demo=True)
        folder.assert_not_called()
        load.assert_not_called()
        self.assertIn("отключено", text)


class WindowTests(unittest.TestCase):
    def test_demo_window_details_and_save(self) -> None:
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Нет доступного рабочего стола для Tk.")
        self.addCleanup(root.destroy)
        root.withdraw()
        window = RebootWindow(root, is_demo=True)

        def wait_for_result() -> None:
            if window.diagnosis is None:
                root.after(15, wait_for_result)
            else:
                root.quit()

        root.after(3_000, root.quit)
        root.after_idle(wait_for_result)
        root.mainloop()
        self.assertIsNotNone(window.diagnosis)
        self.assertIsNotNone(window.logo)
        self.assertIn(BRAND, root.title())
        self.assertIn("Последняя загрузка", window.episode_list.get())
        self.assertIn("BugcheckCode 0x9F", window.text.get("1.0", "end"))
        window.details_button.invoke()
        self.assertIn("Таймлайн", window.text.get("1.0", "end"))
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "отчёт.txt"
            with patch("reboot_gui.filedialog.asksaveasfilename", return_value=str(file)):
                window.save_button.invoke()
            self.assertIn("BugcheckCode 0x9F", file.read_text(encoding="utf-8"))
