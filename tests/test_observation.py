"""Наблюдение, восстановление журнала и осторожные выводы об отключении."""

import io
import os
import subprocess
import sys
import tempfile
import time
import tkinter as tk
import unittest
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from unittest.mock import patch
from xml.etree.ElementTree import Element

from evtx_reader import Journal, parse_xml
from observation import Observation, ObservationBusy, Sample, find_related_boot, load_latest, lock_observation
from observation import observe, render_observation
from reboot_gui import RebootWindow, Scan, get_observation_text
from sensor_reader import Readings, SensorReader, Temperature, calculate_cpu_load, parse_readings
from test_reboot_check import make_event, make_power, make_restart, xml_bytes

PROJECT = Path(__file__).resolve().parents[1]
REFERENCE = datetime(2026, 11, 20, 15, 45, tzinfo=UTC)


class ExampleSensors(SensorReader):
    def __init__(self) -> None:
        self.closed = False

    def read(self) -> Readings:
        return Readings(35, 80, (Temperature("gpu", 0, "nvml", 93, 100),))

    def start(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


def make_observation(
    *temperatures: Temperature, stopped: datetime | None = None, clock_changed: bool = False,
) -> Observation:
    samples = tuple(Sample(REFERENCE + timedelta(seconds=index * 2), Readings(35, 50, (temperature,)))
                    for index, temperature in enumerate(temperatures))
    return Observation(REFERENCE, samples, stopped, False, clock_changed)


def make_journal(*events: Element) -> Journal:
    return parse_xml(io.BytesIO(xml_bytes(*events)))


class ObservationReportTests(unittest.TestCase):
    def test_hot_gpu_supports_cooling_check_without_claiming_cause(self) -> None:
        observation = make_observation(
            Temperature("gpu", 0, "nvml", 84, 100),
            Temperature("gpu", 0, "nvml", 96, 100),
            Temperature("gpu", 0, "nvml", 99, 100),
        )
        journal = make_journal(make_restart(1), make_power(2))
        report = render_observation(observation, journal)
        self.assertIn("Датчики у порога отключения перед концом записи — GPU 1 (NVIDIA)", report)
        self.assertIn("Причина пока не установлена", report)
        self.assertIn("температура выросла на 15 °C", report)
        self.assertIn("Точный момент отключения", report)
        self.assertIn("EventID 41", report)

    def test_normal_temperatures_do_not_confirm_power_issue(self) -> None:
        observation = make_observation(Temperature("cpu", 0, "wmi", 61))
        journal = make_journal(make_restart(1), make_power(2))
        report = render_observation(observation, journal)
        self.assertIn("Windows подтвердила нештатное завершение. Причина неизвестна.", report)
        self.assertIn("GPU — температура недоступна", report)
        self.assertIn("Питание здесь не измеряется.", report)

    def test_thermal_signal_does_not_assign_acpi_zone_to_cpu_or_gpu(self) -> None:
        observation = make_observation(Temperature("zone", 0, "acpi", 99, 100))
        journal = make_journal(make_restart(1),
                               make_event(2, "Microsoft-Windows-Kernel-Power", 86, "15:46:04"))
        report = render_observation(observation, journal)
        self.assertIn("критическое термособытие", report)
        self.assertIn("Её привязка к CPU или GPU неизвестна.", report)

    def test_stopped_and_running_sessions_ignore_later_boot(self) -> None:
        stopped = make_observation(Temperature("gpu", 0, "nvml", 62), stopped=REFERENCE)
        journal = make_journal(make_restart(1), make_power(2))
        self.assertIn("Наблюдение остановлено штатно.", render_observation(stopped, journal))
        self.assertNotIn("EventID 41", render_observation(stopped, journal))
        running = make_observation(Temperature("gpu", 0, "nvml", 60))
        self.assertIn("Наблюдение ещё идёт.", render_observation(running, journal, is_running=True))

    def test_matches_first_later_boot_and_disregards_clock_regression(self) -> None:
        observation = make_observation(Temperature("cpu", 0, "wmi", 63))
        journal = make_journal(make_restart(1, "15:01:00"), make_restart(2), make_restart(3, "16:30:00"))
        episode = find_related_boot(journal, observation)
        self.assertIsNotNone(episode)
        self.assertEqual(episode.anchor.record_id, 2)
        clock_changed = make_observation(Temperature("cpu", 0, "wmi", 63), clock_changed=True)
        self.assertIsNone(find_related_boot(journal, clock_changed))


class ObservationStorageTests(unittest.TestCase):
    def test_partial_tail_preserves_first_sample_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stop = Event()
            sensor = ExampleSensors()
            observe(root, stop, stop.set, lambda: sensor)
            path = next(root.glob("*.jsonl"))
            with path.open("ab") as output:
                output.write(b'{"kind":"sample","at":"')
            recovered = load_latest(root)
            self.assertIsNotNone(recovered)
            self.assertTrue(recovered.is_incomplete)
            self.assertIsNotNone(recovered.stopped)
            self.assertEqual(recovered.samples[0].readings.gpu_load, 80)
            self.assertTrue(sensor.closed)

    @unittest.skipUnless(os.name == "nt", "Файловая блокировка Windows.")
    def test_rejects_second_writer(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with lock_observation(root), self.assertRaises(ObservationBusy):
                observe(root, Event(), lambda: None, ExampleSensors)

    def test_force_kill_leaves_durable_sample_without_stop_marker(self) -> None:
        program = """
import sys
from pathlib import Path
from threading import Event
from observation import observe
from sensor_reader import Readings, SensorReader
class SyntheticReader(SensorReader):
    def __init__(self): pass
    def read(self): return Readings(23, 45)
    def start(self): pass
    def close(self): pass
folder = Path(sys.argv[1])
observe(folder, Event(), lambda: (folder / 'ready').touch(), SyntheticReader)
"""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with subprocess.Popen([sys.executable, "-B", "-c", program, str(root)], cwd=PROJECT) as process:
                deadline = time.monotonic() + 6
                try:
                    while not (root / "ready").exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue((root / "ready").exists())
                finally:
                    process.kill()
                    process.wait(timeout=3)
            recovered = load_latest(root)
            self.assertIsNotNone(recovered)
            self.assertIsNone(recovered.stopped)
            self.assertEqual(recovered.samples[0].readings.cpu_load, 23)
            with (patch("reboot_gui.get_observation_folder", return_value=root),
                  patch("reboot_gui.scan_system", return_value=Scan(Journal(())))):
                report = get_observation_text()
            self.assertIn("Последний сохранённый замер", report)
            self.assertIn("Причину по доступным данным определить нельзя", report)

    def test_invalid_and_missing_sensor_values_are_not_zeroes(self) -> None:
        invalid = {"component": "gpu", "index": 0, "source": "nvml", "celsius": float("nan")}
        reading = parse_readings({"cpu_load": False, "gpu_load": 0, "temperatures": [invalid]})
        self.assertIsNone(reading.cpu_load)
        self.assertEqual(reading.gpu_load, 0)
        self.assertEqual(reading.temperatures, ())
        self.assertEqual(calculate_cpu_load((100, 200), (130, 300)), 70)


class ObservationWindowTests(unittest.TestCase):
    def wait_for(self, root: tk.Tk, ready: Callable[[], bool]) -> None:
        deadline = time.monotonic() + 3
        while not ready() and time.monotonic() < deadline:
            root.update()
            time.sleep(0.015)
        self.assertTrue(ready())

    def test_start_stop_and_view_saved_result(self) -> None:
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Нет доступного рабочего стола для Tk.")
        self.addCleanup(root.destroy)
        root.withdraw()

        def run_example(folder: Path, stop: Event, on_started: Callable[[], None]) -> None:
            observe(folder, stop, on_started, ExampleSensors, interval=0.05)

        with tempfile.TemporaryDirectory() as folder:
            with (patch("reboot_gui.read_system", return_value=Journal(())),
                  patch("reboot_gui.get_observation_folder", return_value=Path(folder)),
                  patch("reboot_gui.observe", side_effect=run_example)):
                window = RebootWindow(root)
                window.observe_button.invoke()
                self.wait_for(root, lambda: "Наблюдение идёт" in window.observation_status.get())
                window.observe_button.invoke()
                self.wait_for(root, lambda: window.observation_stop is None)
                window.show_observation()
                result = window.result_window
                self.assertIsNotNone(result)
                text = next(widget for widget in result.winfo_children()[0].winfo_children()
                            if isinstance(widget, tk.Text))
                self.wait_for(root, lambda: "Наблюдение остановлено штатно." in text.get("1.0", "end"))
                self.assertIn("Нагрузка GPU — последний замер 80 %", text.get("1.0", "end"))
