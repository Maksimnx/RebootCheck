"""Переносимое окно диагностики перезапуска Windows от MAKSer.lt."""

import ctypes
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from diagnosis import Diagnosis, Episode, analyze_system, find_system_episodes
from evtx_reader import Journal, JournalError, parse_xml, read_system
from observation import (
    ObservationBusy, get_observation_folder, load_latest, lock_observation, observe, render_observation,
)
from reboot_check import save_report
from report import cite, describe, format_time, render_report, select_rows

TITLE = "Почему перезагрузился ПК?"
BRAND = "makser.lt"
RESOURCES = Path(__file__).resolve().parent
DEMO_XML = RESOURCES / "tests" / "fixtures" / "demo.xml"
ASSETS = RESOURCES / "assets"
POLL_INTERVAL_MS = 75
DEMO_OBSERVATION_DISABLED = "В демо наблюдение отключено."
PREVIEW_EVENTS = 4
SURFACE = "#FFFFFF"
BACKGROUND = "#F1F4F4"
INK = "#182423"
SECONDARY = "#455955"
ACCENT = "#235850"
FONT = "Segoe UI"


@dataclass(frozen=True)
class Scan:
    journal: Journal
    episodes: tuple[Episode, ...] = ()
    error: str = ""


def scan_system(is_demo: bool = False) -> Scan:
    try:
        if is_demo:
            with DEMO_XML.open("rb") as source:
                journal = parse_xml(source)
        else:
            journal = read_system()
    except (JournalError, OSError) as error:
        message = str(error) if isinstance(error, JournalError) else "Не удалось открыть данные проверки."
        return Scan(Journal(()), error=message)
    return Scan(journal, find_system_episodes(journal))


def get_local_zone(episode: Episode | None) -> timezone:
    reference = episode.anchor.time if episode else datetime.now(UTC)
    offset = reference.astimezone().utcoffset()
    return timezone(offset) if offset is not None else UTC


def format_episode(episode: Episode, index: int) -> str:
    label = "Последняя загрузка" if index == 0 else "Более ранняя загрузка"
    if not episode.is_boot:
        label = "Запрос на выключение или перезапуск"
    elif not episode.has_kernel_boundary:
        label = "Признак последней загрузки" if index == 0 else "Признак более ранней загрузки"
    return f"{label} · {format_time(episode.anchor.time, get_local_zone(episode))}"


def preview_rows(diagnosis: Diagnosis, zone: timezone) -> list[tuple[str, str]]:
    rows = [("summary", " ".join(diagnosis.summary)), ("heading", "Что проверить первым"),
            ("body", diagnosis.first_check)]
    if diagnosis.evidence:
        rows.append(("heading", "Что известно"))
    for item in select_rows(diagnosis, PREVIEW_EVENTS):
        rows.append(("fact", describe(item.event)))
        rows.append(("meta", cite(item.event, zone)))
    if diagnosis.warnings:
        rows.append(("heading", "Ограничения"))
        rows.extend(("body", warning) for warning in diagnosis.warnings)
    return rows


def configure_style(root: tk.Tk) -> ttk.Style:
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TButton", font=(FONT, 10), padding=(14, 9), foreground=INK,
                    background=SURFACE, bordercolor="#9CAEA9", focuscolor=ACCENT)
    style.map("TButton", background=[("active", "#E6EFED")], foreground=[("disabled", "#677874")])
    style.configure("Save.TButton", foreground=SURFACE, background=ACCENT, bordercolor=ACCENT,
                    focuscolor=SURFACE)
    style.map("Save.TButton", background=[("disabled", "#DDE6E4"), ("active", "#17463F")],
              foreground=[("disabled", "#526662"), ("active", SURFACE)])
    style.configure("TCombobox", padding=8)
    style.map("TCombobox", fieldbackground=[("readonly", SURFACE)],
              foreground=[("readonly", INK)], selectbackground=[("readonly", "#D5EAE6")],
              selectforeground=[("readonly", INK)])
    return style


def save_text(parent: tk.Misc, text: str, name: str) -> bool:
    path = filedialog.asksaveasfilename(parent=parent, title="Сохранить отчёт", initialfile=name,
                                       defaultextension=".txt", filetypes=[("Текстовый отчёт", "*.txt")])
    if not path:
        return False
    try:
        save_report(Path(path), text)
    except OSError:
        messagebox.showerror("Отчёт не сохранён", "Выберите папку с правом записи.", parent=parent)
        return False
    return True


def get_observation_text(is_demo: bool = False) -> str:
    if is_demo:
        return DEMO_OBSERVATION_DISABLED
    try:
        folder = get_observation_folder()
        observation = load_latest(folder)
        if observation is None:
            return "Сеансов пока нет. Нажмите «Начать наблюдение» и оставьте программу открытой."
        is_running = False
        if observation.stopped is None:
            try:
                with lock_observation(folder):
                    pass
            except ObservationBusy:
                is_running = True
        scan = scan_system(is_demo) if not is_running and observation.stopped is None else Scan(Journal(()))
        return render_observation(observation, scan.journal, scan.error, is_running)
    except OSError:
        return "Не удалось прочитать результат наблюдения. Проверьте доступ к локальной папке программы."


class RebootWindow:
    """Окно и фоновой запуск чтения журнала."""

    def __init__(self, root: tk.Tk, is_demo: bool = False) -> None:
        self.root = root
        self.is_demo = is_demo
        self.results: Queue[Scan] = Queue(maxsize=1)
        self.scan = Scan(Journal(()))
        self.diagnosis: Diagnosis | None = None
        self.zone = UTC
        self.show_details = False
        self.is_reading = False
        self.status = tk.StringVar(root)
        self.observation_status = tk.StringVar(root, "Запись на диск каждые 2 с")
        self.observation_queue: Queue[tuple[bool, str]] = Queue()
        self.observation_stop: Event | None = None
        self.result_window: tk.Toplevel | None = None
        self.close_requested = False
        self.logo: tk.PhotoImage | None = None
        root.title(f"{TITLE} | {BRAND}")
        root.geometry("760x665")
        root.minsize(600, 510)
        root.configure(background=BACKGROUND)
        configure_style(root)
        self.build_header()
        self.build_content()
        self.build_actions()
        self.build_observation_actions()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after_idle(self.refresh)

    def build_header(self) -> None:
        header = tk.Frame(self.root, background=SURFACE, padx=26, pady=13)
        header.pack(fill="x")
        brand = tk.Frame(header, background=SURFACE, takefocus=False)
        brand.pack(side="right", padx=(16, 0))
        try:
            self.logo = tk.PhotoImage(file=ASSETS / "makser-logo.png")
            tk.Label(brand, image=self.logo, background=SURFACE, borderwidth=0).pack()
            self.root.iconbitmap(str(ASSETS / "makser.ico"))
        except tk.TclError:
            self.root.iconname("MAKSer")
        tk.Label(brand, text=BRAND, font=(FONT, 9, "bold"), background=SURFACE,
                 foreground=SECONDARY).pack()
        tk.Label(header, text=TITLE, font=(FONT, 19, "bold"), background=SURFACE,
                 foreground=INK, anchor="w").pack(fill="x", pady=(9, 0))
        tk.Label(header, textvariable=self.status, font=(FONT, 10), background=SURFACE,
                 foreground=SECONDARY, anchor="w").pack(fill="x", pady=(3, 7))

    def build_content(self) -> None:
        content = tk.Frame(self.root, background=BACKGROUND)
        content.pack(side="top", fill="both", expand=True, padx=24, pady=(15, 0))
        toolbar = tk.Frame(content, background=BACKGROUND)
        toolbar.pack(fill="x", pady=(0, 9))
        tk.Label(toolbar, text="Эпизод", background=BACKGROUND, foreground=INK,
                 font=(FONT, 10, "bold")).pack(side="left", padx=(0, 12))
        self.episode_list = ttk.Combobox(toolbar, state="disabled", font=(FONT, 10))
        self.episode_list.pack(side="left", fill="x", expand=True)
        self.episode_list.bind("<<ComboboxSelected>>", self.select_episode)
        pane = tk.Frame(content, background=SURFACE, highlightthickness=1, highlightbackground="#CBD5D2")
        pane.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(pane, orient="vertical")
        scroll.pack(side="right", fill="y")
        self.text = tk.Text(pane, wrap="word", height=12, width=1, background=SURFACE,
                            foreground=INK, font=(FONT, 11), padx=19, pady=15, relief="flat",
                            borderwidth=0, state="disabled", yscrollcommand=scroll.set,
                            highlightthickness=2, highlightcolor=ACCENT, highlightbackground=SURFACE)
        self.text.pack(side="left", fill="both", expand=True)
        scroll.configure(command=self.text.yview)
        self.text.tag_configure("summary", font=(FONT, 15, "bold"), foreground=ACCENT,
                                spacing1=2, spacing2=4, spacing3=14)
        self.text.tag_configure("heading", font=(FONT, 11, "bold"), spacing1=10, spacing3=4)
        self.text.tag_configure("body", spacing2=3, spacing3=5)
        self.text.tag_configure("fact", spacing1=4, spacing2=2)
        self.text.tag_configure("meta", foreground=SECONDARY, font=(FONT, 9), spacing3=4)

    def build_actions(self) -> None:
        actions = tk.Frame(self.root, background=BACKGROUND)
        actions.pack(fill="x", padx=24, pady=15)
        self.refresh_button = ttk.Button(actions, text="Проверить снова", command=self.refresh)
        self.refresh_button.pack(side="left")
        self.details_button = ttk.Button(actions, text="Таймлайн и детали", command=self.toggle_details)
        self.details_button.pack(side="left", padx=9)
        self.save_button = ttk.Button(actions, text="Сохранить отчёт", style="Save.TButton",
                                      command=self.save)
        self.save_button.pack(side="right")

    def build_observation_actions(self) -> None:
        actions = tk.Frame(self.root, background=BACKGROUND)
        actions.pack(fill="x", padx=24, pady=(0, 15))
        ttk.Separator(actions).pack(fill="x", pady=(0, 10))
        self.observe_button = ttk.Button(actions, text="Начать наблюдение", command=self.toggle_observation)
        self.observe_button.pack(side="left")
        result_button = ttk.Button(actions, text="Результат наблюдения", command=self.show_observation)
        result_button.pack(side="left", padx=9)
        if self.is_demo:
            self.observe_button.state(["disabled"])
            result_button.state(["disabled"])
            self.observation_status.set(DEMO_OBSERVATION_DISABLED)
        tk.Label(actions, textvariable=self.observation_status, background=BACKGROUND,
                 foreground=SECONDARY, font=(FONT, 9), wraplength=215, justify="right").pack(side="right")

    def toggle_observation(self) -> None:
        if self.is_demo:
            return
        if self.observation_stop is not None:
            self.observation_stop.set()
            self.observe_button.state(["disabled"])
            self.observation_status.set("Завершаю запись…")
            return
        self.observation_stop = Event()
        self.observe_button.state(["disabled"])
        self.observation_status.set("Создаю журнал…")
        Thread(target=self.record_observation, args=(self.observation_stop,), daemon=True).start()
        self.root.after(POLL_INTERVAL_MS, self.poll_observation)

    def record_observation(self, stop: Event) -> None:
        if self.is_demo:
            return
        message = "Наблюдение сохранено"
        try:
            observe(get_observation_folder(), stop,
                    lambda: self.observation_queue.put((False, "Наблюдение идёт · каждые 2 с")))
        except ObservationBusy:
            message = "Наблюдение уже идёт в другом окне"
        except (OSError, ValueError):
            message = "Не удалось записать наблюдение"
        self.observation_queue.put((True, message))

    def poll_observation(self) -> None:
        try:
            finished, message = self.observation_queue.get_nowait()
        except Empty:
            self.root.after(POLL_INTERVAL_MS, self.poll_observation)
            return
        self.observation_status.set(message)
        if finished:
            self.observation_stop = None
            if self.close_requested:
                self.root.destroy()
                return
        self.observe_button.configure(text="Начать наблюдение" if finished else "Остановить наблюдение")
        if finished or (self.observation_stop is not None and not self.observation_stop.is_set()):
            self.observe_button.state(["!disabled"])
        if not finished:
            self.root.after(POLL_INTERVAL_MS, self.poll_observation)

    def set_rows(self, rows: list[tuple[str, str]]) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        for tag, line in rows:
            self.text.insert("end", f"{line}\n", tag)
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

    def refresh(self) -> None:
        if self.is_reading:
            return
        self.is_reading = True
        self.diagnosis = None
        self.show_details = False
        self.status.set("Читаю журнал «Система»…" if not self.is_demo else "Загружаю демонстрационный пример…")
        self.episode_list.configure(state="disabled", values=())
        self.episode_list.set("")
        self.refresh_button.state(["disabled"])
        self.details_button.state(["disabled"])
        self.save_button.state(["disabled"])
        self.set_rows([("body", "Проверяю записи о загрузке и завершении работы Windows.")])
        Thread(target=self.read_in_background, daemon=True).start()
        self.root.after(POLL_INTERVAL_MS, self.poll)

    def read_in_background(self) -> None:
        self.results.put(scan_system(self.is_demo))

    def poll(self) -> None:
        try:
            self.scan = self.results.get_nowait()
        except Empty:
            self.root.after(POLL_INTERVAL_MS, self.poll)
            return
        self.is_reading = False
        self.refresh_button.state(["!disabled"])
        self.details_button.state(["!disabled"])
        self.save_button.state(["!disabled"])
        self.show_result()

    def show_result(self) -> None:
        if self.scan.episodes:
            labels = tuple(format_episode(episode, index) for index, episode in enumerate(self.scan.episodes))
            self.episode_list.configure(state="readonly", values=labels)
            self.episode_list.current(0)
        else:
            self.episode_list.set("Эпизод не найден" if not self.scan.error else "Журнал недоступен")
        self.status.set("Демонстрационный пример" if self.is_demo else "Этот компьютер · журнал Windows «Система»")
        self.select_episode()

    def select_episode(self, event: tk.Event | None = None) -> None:
        index = self.episode_list.current()
        episode = self.scan.episodes[index] if index >= 0 else None
        self.zone = get_local_zone(episode)
        self.diagnosis = analyze_system(self.scan.journal, episode, self.scan.error)
        self.render()

    def render(self) -> None:
        if self.diagnosis is None:
            return
        if self.show_details:
            text = render_report(self.diagnosis, self.zone)
            headings = {"Что известно", "Наиболее вероятные версии", "Что проверить первым", "Таймлайн"}
            rows = [("heading" if line in headings else "body", line) for line in text.splitlines()[2:]]
        else:
            rows = preview_rows(self.diagnosis, self.zone)
        self.details_button.configure(text="Краткий вывод" if self.show_details else "Таймлайн и детали")
        self.set_rows(rows)

    def toggle_details(self) -> None:
        self.show_details = not self.show_details
        self.render()

    def save(self) -> None:
        if self.diagnosis is None:
            return
        if save_text(self.root, render_report(self.diagnosis, self.zone), "report.txt"):
            self.status.set("Отчёт сохранён в UTF-8.")

    def show_observation(self) -> None:
        if self.is_demo:
            return
        if self.result_window is not None and self.result_window.winfo_exists():
            self.result_window.lift()
            return
        window = tk.Toplevel(self.root)
        self.result_window = window
        window.title(f"Результат наблюдения | {BRAND}")
        window.geometry("700x520")
        window.minsize(500, 365)
        window.configure(background=BACKGROUND, padx=20, pady=16)
        window.transient(self.root)
        text = ScrolledText(window, wrap="word", background=SURFACE, foreground=INK,
                            font=(FONT, 11), padx=14, pady=12, relief="flat")
        text.pack(fill="both", expand=True)
        text.tag_configure("headline", font=(FONT, 13, "bold"), foreground=ACCENT)
        text.insert("1.0", "Читаю сохранённые замеры и сверяю их с журналом Windows…")
        text.configure(state="disabled")
        output: Queue[str] = Queue(maxsize=1)
        save = ttk.Button(window, text="Сохранить отчёт", style="Save.TButton", state="disabled")
        save.pack(side="right", pady=(12, 0))
        Thread(target=lambda: output.put(get_observation_text(self.is_demo)), daemon=True).start()
        self.root.after(POLL_INTERVAL_MS, self.poll_result_window, window, text, save, output)

    def poll_result_window(
        self, window: tk.Toplevel, text: ScrolledText, save: ttk.Button, output: Queue[str],
    ) -> None:
        if not window.winfo_exists():
            return
        try:
            report = output.get_nowait()
        except Empty:
            self.root.after(POLL_INTERVAL_MS, self.poll_result_window, window, text, save, output)
            return
        text.configure(state="normal")
        text.delete("1.0", "end")
        for index, line in enumerate(report.splitlines()):
            text.insert("end", f"{line}\n", "headline" if index in {0, 2} else ())
        text.configure(state="disabled")
        save.configure(command=lambda: save_text(window, report, "observation-report.txt"), state="normal")

    def close(self) -> None:
        if self.observation_stop is None:
            self.root.destroy()
            return
        self.close_requested = True
        self.observation_stop.set()
        self.observation_status.set("Сохраняю окончание наблюдения…")


def enable_dpi_awareness() -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except AttributeError:
            ctypes.windll.user32.SetProcessDPIAware()


def main() -> None:
    enable_dpi_awareness()
    root = tk.Tk()
    RebootWindow(root, is_demo=sys.argv[1:] == ["--demo"])
    root.mainloop()


if __name__ == "__main__":
    main()
