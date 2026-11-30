"""Выделение эпизодов и оценка сигналов журнала Windows."""

import re
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from evtx_reader import Event, Journal

BOOT = ("microsoft-windows-kernel-general", 12)
CLOCK = ("microsoft-windows-kernel-general", 1)
REQUEST = ("user32", 1074)
POWER = ("microsoft-windows-kernel-power", 41)
UNEXPECTED = ("eventlog", 6008)
BOOT_VERSION = ("eventlog", 6009)
SERVICE_START = ("eventlog", 6005)
SHUTDOWN = {("microsoft-windows-kernel-general", 13), ("eventlog", 6006)}
BUGCHECK = {
    ("microsoft-windows-wer-systemerrorreporting", 1001),
    ("wer-systemerrorreporting", 1001), ("bugcheck", 1001),
}
DUMP_ERROR = {("volmgr", 46), ("volmgr", 161)}
WHEA_CORRECTED = {("microsoft-windows-whea-logger", number) for number in (17, 19, 47)}
WHEA_FATAL = {("microsoft-windows-whea-logger", number) for number in (1, 18, 20, 46)}
STORAGE = {
    ("disk", 7), ("disk", 11), ("disk", 51), ("disk", 153), ("disk", 157),
    ("storahci", 129), ("stornvme", 129), ("iastorac", 129),
    ("microsoft-windows-storport", 129), ("ntfs", 55), ("microsoft-windows-ntfs", 55),
}
DISPLAY = ("display", 4101)
THERMAL = ("microsoft-windows-kernel-power", 86)
START_MARKS = {BOOT, POWER, UNEXPECTED, BOOT_VERSION}
START_REPORTS = START_MARKS | BUGCHECK | {THERMAL}
SIGNALS = WHEA_CORRECTED | WHEA_FATAL | STORAGE | {DISPLAY}
RELEVANT = START_REPORTS | SHUTDOWN | DUMP_ERROR | SIGNALS | {REQUEST, CLOCK, SERVICE_START}
START_CLUSTER = timedelta(minutes=3)
LATE_BOOT_REPORT = timedelta(minutes=15)
REQUEST_LINK = timedelta(hours=1)
NEAR_FAILURE = timedelta(minutes=5)
PRIOR_STARTUP = timedelta(minutes=2)
CLOCK_JUMP = timedelta(minutes=2)
DEFAULT_BEFORE = 15
DEFAULT_AFTER = 10
LIVE_BEFORE = 60
LIVE_AFTER = 15
LIVE_EPISODE_LIMIT = 5


@dataclass(frozen=True)
class Episode:
    anchor: Event
    request: Event | None
    lower_record: int
    upper_record: int | None
    start_records: frozenset[int] = frozenset()
    has_kernel_boundary: bool = False
    previous_start: datetime | None = None

    @property
    def is_boot(self) -> bool:
        return bool(self.start_records)


@dataclass(frozen=True)
class Evidence:
    event: Event
    phase: str


@dataclass(frozen=True)
class Hypothesis:
    priority: str
    title: str
    support: tuple[Event, ...]
    limitation: str


@dataclass(frozen=True)
class Diagnosis:
    summary: tuple[str, str]
    evidence: tuple[Evidence, ...]
    hypotheses: tuple[Hypothesis, ...]
    first_check: str
    warnings: tuple[str, ...]
    window: tuple[datetime, datetime] | None


def group_starts(events: tuple[Event, ...]) -> list[list[Event]]:
    """Собирает стартовые записи в порядке RecordID, даже при переводе часов."""
    groups: list[list[Event]] = []
    can_join = False
    for event in events:
        key = event.key
        if key in SHUTDOWN or key == REQUEST:
            can_join = False
        if key not in START_REPORTS:
            continue
        cluster = groups[-1] if groups else []
        keys = {item.key for item in cluster}
        limit = LATE_BOOT_REPORT if key in BUGCHECK and keys & START_MARKS else START_CLUSTER
        close = bool(cluster and abs(event.time - cluster[0].time) <= limit)
        # Две записи о старте ядра всегда означают две границы.
        # Повтор мягкого маркера тоже разрывает группу при отсутствии 12.
        can_attach = can_join and close and key not in keys
        can_attach &= key != BOOT or keys.isdisjoint({BOOT, BOOT_VERSION, UNEXPECTED})
        if not can_attach:
            groups.append([event])
        else:
            cluster.append(event)
        can_join = True
    return groups


def find_episodes(journal: Journal) -> tuple[Episode, ...]:
    groups = group_starts(journal.events)
    requests = [event for event in journal.events if event.key == REQUEST]
    episodes: list[Episode] = []
    lower_record = 0
    previous_start = None
    request_index = 0
    for index, cluster in enumerate(groups):
        first = cluster[0]
        kernel = next((item for item in cluster if item.key == BOOT), None)
        anchor = kernel or first
        prior_requests: list[Event] = []
        while request_index < len(requests) and requests[request_index].record_id < first.record_id:
            prior_requests.append(requests[request_index])
            request_index += 1
        request = prior_requests[-1] if prior_requests else None
        episodes.extend(Episode(item, item, lower_record, None) for item in prior_requests[:-1])
        if request and not -CLOCK_JUMP <= anchor.time - request.time <= REQUEST_LINK:
            episodes.append(Episode(request, request, lower_record, None))
            request = None
        upper_record = groups[index + 1][0].record_id if index + 1 < len(groups) else None
        if request_index < len(requests):
            next_request = requests[request_index].record_id
            upper_record = min(upper_record, next_request) if upper_record else next_request
        episodes.append(Episode(anchor, request, lower_record, upper_record,
                                frozenset(item.record_id for item in cluster),
                                kernel is not None, previous_start))
        lower_record = max(item.record_id for item in cluster)
        previous_start = anchor.time
    episodes.extend(Episode(item, item, lower_record, None) for item in requests[request_index:])
    return tuple(episodes)


def pick_candidates(
    episodes: tuple[Episode, ...], time: datetime | None, before: int, after: int,
) -> tuple[Episode, ...]:
    if time is None:
        return tuple(reversed(episodes[-5:]))
    start, end = get_window(time, before, after)
    matches = (
        item for item in episodes
        if start <= item.anchor.time <= end
        or (item.request is not None and start <= item.request.time <= end)
    )
    return tuple(sorted(matches, key=lambda item: abs(item.anchor.time - time)))


def get_window(time: datetime, before: int, after: int) -> tuple[datetime, datetime]:
    return time - timedelta(minutes=before), time + timedelta(minutes=after)


def get_evidence(
    journal: Journal, episode: Episode, window: tuple[datetime, datetime],
) -> tuple[Evidence, ...]:
    start, end = window
    if not episode.is_boot:
        return (Evidence(episode.anchor, "граница неизвестна"),)
    evidence = []
    boundary_record = min(episode.start_records)
    for event in journal.events:
        if event.key not in RELEVANT or not start <= event.time <= end:
            continue
        if event.record_id in episode.start_records:
            phase = "граница запуска" if event.key == BOOT else "после запуска"
        elif episode.lower_record < event.record_id < boundary_record:
            if event.key not in SIGNALS | SHUTDOWN | DUMP_ERROR | {REQUEST, CLOCK}:
                continue
            if event.key == REQUEST and event != episode.request:
                continue
            if event.key in SHUTDOWN:
                if episode.request is None or event.record_id < episode.request.record_id:
                    continue
            if (event.key in SIGNALS | DUMP_ERROR and episode.previous_start is not None
                    and timedelta(0) <= event.time - episode.previous_start <= PRIOR_STARTUP):
                continue
            phase = "до сбоя / запуска" if episode.has_kernel_boundary else "граница неизвестна"
        elif event.record_id >= boundary_record and (
            episode.upper_record is None or event.record_id < episode.upper_record
        ):
            if event.key not in SIGNALS | DUMP_ERROR | {SERVICE_START, CLOCK}:
                continue
            phase = "после запуска" if episode.has_kernel_boundary else "граница неизвестна"
        else:
            continue
        if event.key == DUMP_ERROR and abs(event.time - episode.anchor.time) > START_CLUSTER:
            continue
        evidence.append(Evidence(event, phase))
    return tuple(evidence)


def get_bugcheck(event: Event) -> int:
    if event.key == POWER:
        code = event.field("BugcheckCode")
        return int(code, 10) if re.fullmatch(r"[0-9]{1,10}", code) else 0
    if event.key in BUGCHECK:
        code = event.field("BugcheckCode", "param1", "#1").strip()
        match = re.match(r"0x([0-9a-f]{1,8})(?=\s|\(|$)", code, re.IGNORECASE)
        if match:
            return int(match[1], 16)
        if re.fullmatch(r"[0-9]{1,10}", code):
            return int(code, 10)
    return 0


def get_whea_hypothesis(events: tuple[Event, ...]) -> Hypothesis | None:
    groups: dict[tuple[str, int, str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.key in WHEA_CORRECTED | WHEA_FATAL:
            groups[(*event.key, event.field("ErrorSource"), event.field("ErrorType"))].append(event)
    if not groups:
        return None
    strongest = max(groups.values(), key=lambda items: (items[0].key in WHEA_FATAL, len(items)))
    is_fatal = strongest[0].key in WHEA_FATAL
    if len(strongest) == 1 and not is_fatal:
        return None
    title = "Аппаратная ошибка по WHEA" if is_fatal else "Серия исправленных аппаратных ошибок WHEA"
    return Hypothesis("средний", title, tuple(strongest[-3:]),
                      "Нужны данные об устройстве и линии связи. Запись WHEA не определяет виновную деталь.")


def get_hypotheses(
    evidence: tuple[Evidence, ...], reference: datetime, is_clean: bool,
) -> tuple[Hypothesis, ...]:
    events = tuple(item.event for item in evidence)
    crashed = tuple(event for event in events if get_bugcheck(event) or event.key in BUGCHECK)
    if is_clean and not crashed:
        support = tuple(event for event in events if event.key in SHUTDOWN | {REQUEST, BOOT, BOOT_VERSION})
        return (Hypothesis("высокий", "Штатная последовательность выключения и запуска", support,
                           "Для причины запроса доступны только поля 1074."),)
    results = []
    if crashed:
        results.append(Hypothesis("высокий", "Windows зафиксировала системный сбой", crashed[:3],
                                  "Для поиска виновного драйвера или детали нужен анализ дампа."))
    before = tuple(item.event for item in evidence if item.phase == "до сбоя / запуска"
                   and timedelta(0) <= reference - item.event.time <= NEAR_FAILURE)
    whea = get_whea_hypothesis(before)
    thermal = tuple(item for item in events if item.key == THERMAL)
    storage = tuple(item for item in before if item.key in STORAGE)
    display = tuple(item for item in before if item.key == DISPLAY)
    if thermal:
        results.append(Hypothesis("средний", "Критическое термособытие", thermal[-2:],
                                  "Для определения источника нагрева нужны температура и осмотр системы охлаждения."))
    if whea:
        results.append(whea)
    if storage:
        results.append(Hypothesis("средний" if len(storage) > 1 else "слабый",
                                  "Сбой обмена с накопителем или контроллером", storage[-3:],
                                  "Нужны данные о состоянии накопителя и интерфейса. Связь с перезапуском не установлена."))
    if display:
        results.append(Hypothesis("слабый", "Проблема в графической подсистеме", display[-2:],
                                  "Драйвер восстановился. Дальнейшая связь с перезапуском не установлена."))
    return tuple(results[:3])


def get_warnings(
    journal: Journal, window: tuple[datetime, datetime], suggested_time: datetime | None,
) -> tuple[str, ...]:
    warnings = list(journal.warnings)
    if not journal.events:
        return (*warnings, "В файле нет доступных записей канала System.")
    start, end = window
    times = [event.time for event in journal.events]
    first, last = min(times), max(times)
    if end < first or start > last:
        warnings.append("Журнал не покрывает указанное окно.")
    elif first > start or last < end:
        warnings.append("Журнал покрывает только часть указанного окна.")
    if suggested_time and not first <= suggested_time <= last:
        warnings.append("Указанное время находится за пределами записей журнала.")
    if any(one.time - two.time >= CLOCK_JUMP and start <= two.time <= end
           for one, two in zip(journal.events, journal.events[1:])):
        warnings.append("Временные отметки идут назад. Для границ используется порядок RecordID.")
    return tuple(warnings)


def get_summary(
    evidence: tuple[Evidence, ...], hypotheses: tuple[Hypothesis, ...], is_clean: bool,
) -> tuple[str, str]:
    keys = {item.event.key for item in evidence}
    has_request = REQUEST in keys
    crashed = bool(hypotheses and hypotheses[0].title == "Windows зафиксировала системный сбой")
    if keys & {POWER, UNEXPECTED}:
        opening = "Нештатное завершение подтверждено."
        if has_request:
            opening += " Перед запуском также зарегистрирован запрос на выключение или перезапуск."
        if crashed:
            return opening, "Windows зафиксировала системный сбой. Точный момент сбоя неизвестен."
        if hypotheses:
            return opening, "Точный момент и первопричина сбоя неизвестны."
        return opening, "Причину по этому журналу определить нельзя."
    if crashed:
        return "Windows зафиксировала системный сбой.", "Точный момент и первопричина сбоя неизвестны."
    if THERMAL in keys:
        return ("Windows зарегистрировала выключение по критическому термособытию.",
                "Точный момент и источник нагрева по времени записи определить нельзя.")
    if is_clean:
        return ("После запроса журнал подтверждает штатное завершение и последующий запуск.",
                "Причину запроса можно уточнить по полям события 1074.")
    if has_request:
        return ("Зафиксирован запрос на выключение или перезапуск.",
                "Штатное завершение по доступным записям не подтверждено.")
    if keys & {BOOT, BOOT_VERSION}:
        return ("В журнале есть признаки запуска Windows.",
                "Обстоятельства предыдущего выключения неизвестны.")
    return ("В выбранном окне эпизод выключения или перезапуска не установлен.",
            "По доступным записям определить причину невозможно.")


def choose_first_check(hypotheses: tuple[Hypothesis, ...], keys: set[tuple[str, int]]) -> str:
    if keys & DUMP_ERROR or any(item.title == "Windows зафиксировала системный сбой" for item in hypotheses):
        return ("Проверьте, есть ли читаемый дамп этого сбоя. Если есть, анализируйте его для поиска "
                "инициатора. Если нет, проверьте возможность записи дампа и наличие свободного места.")
    if THERMAL in keys:
        return ("При выключенном ПК проверьте доступность вентиляционных отверстий. "
                "Если они забиты, начните с обслуживания охлаждения. Если свободны, нужны показания датчиков.")
    if hypotheses:
        support_keys = {event.key for event in hypotheses[0].support}
        if support_keys & (WHEA_CORRECTED | WHEA_FATAL):
            return ("Сверьте, повторяется ли тот же тип WHEA при других сбоях в журнале. "
                    "Если да, проследите, к какому устройству или шине относится серия. "
                    "Если нет, уточните у клиента симптомы в момент сбоя.")
        if support_keys & STORAGE:
            return ("Считайте уже доступные показатели SMART накопителя без запуска теста. "
                    "Если накопитель сообщает об ошибках, начните с сохранности данных. "
                    "Если показатели нормальные, проверьте связь с контроллером и повторяемость записей.")
        if DISPLAY in support_keys:
            return ("Спросите, вернулась ли картинка сама. Если да, начните с журнала видеодрайвера. "
                    "Если нет, уточните, продолжал ли ПК реагировать, и проверьте журнал на системный сбой.")
    if keys & {POWER, UNEXPECTED}:
        return ("Уточните у клиента, экран погас мгновенно или перед этим зависла картинка. "
                "При мгновенном отключении сначала проверьте внешнюю цепь питания. "
                "При зависании ищите дамп и проверьте, мог ли он записаться.")
    if REQUEST in keys:
        return ("Уточните у клиента, выполнялось ли в это время выключение, обновление или перезапуск. "
                "Если да, сопоставьте действие с 1074. Если нет, проверьте журнал задач инициатора.")
    return ("Попросите клиента уточнить время сбоя и время следующего запуска. Если оба времени известны, "
            "повторите анализ с окном, охватывающим их. Если времени нет, сверяйте список эпизодов с клиентом.")


def has_clean_sequence(
    journal: Journal, episode: Episode | None, keys: set[tuple[str, int]],
) -> bool:
    if episode is None or episode.request is None or REQUEST not in keys:
        return False
    if not keys & {BOOT, BOOT_VERSION} or not keys & SHUTDOWN:
        return False
    abnormal = {POWER, UNEXPECTED, THERMAL} | BUGCHECK
    if any(event.record_id in episode.start_records and event.key in abnormal for event in journal.events):
        return False
    return not any(
        one.record_id + 1 < two.record_id and one.record_id < episode.anchor.record_id
        and two.record_id > episode.request.record_id
        for one, two in zip(journal.events, journal.events[1:])
    )


def analyze(
    journal: Journal, episode: Episode | None, when: datetime | None,
    before: int = DEFAULT_BEFORE, after: int = DEFAULT_AFTER,
) -> Diagnosis:
    if when is not None:
        reference = when
    elif episode is not None:
        reference = episode.anchor.time
    else:
        return unavailable(journal)
    window = get_window(reference, before, after)
    evidence = get_evidence(journal, episode, window) if episode else ()
    keys = {item.event.key for item in evidence}
    is_clean = has_clean_sequence(journal, episode, keys)
    cause_reference = min(reference, episode.anchor.time) if episode else reference
    hypotheses = get_hypotheses(evidence, cause_reference, is_clean)
    warnings = get_warnings(journal, window, when)
    if CLOCK in keys:
        warnings += ("В журнале есть запись о переводе часов. Сверьте время с клиентом.",)
    return Diagnosis(get_summary(evidence, hypotheses, is_clean), evidence, hypotheses,
                     choose_first_check(hypotheses, keys), warnings, window)


def unavailable(journal: Journal, error: str = "") -> Diagnosis:
    warnings = journal.warnings + ((error,) if error else ())
    if not error:
        message = ("В журнале нет распознаваемых эпизодов."
                   if journal.events else "В файле нет доступных записей канала System.")
        warnings += (message,)
    first_check = ("Проверьте, что файл открывается в «Просмотре событий». Если открывается, "
                   "сверьте канал и период записи. Если нет, попросите клиента заново экспортировать журнал.")
    return Diagnosis(("Диагноз по доступному журналу невозможен.",
                      "Обстоятельства и причина перезапуска неизвестны."),
                     (), (), first_check, warnings, None)


def find_system_episodes(journal: Journal) -> tuple[Episode, ...]:
    """Выбирает фактические загрузки перед одиночными запросами выключения."""
    episodes = find_episodes(journal)
    boots = tuple(item for item in reversed(episodes) if item.is_boot)
    recent = boots or tuple(reversed(episodes))
    return recent[:LIVE_EPISODE_LIMIT]


def analyze_system(journal: Journal, episode: Episode | None, error: str = "") -> Diagnosis:
    """Применяет правила к запуску на этом же компьютере."""
    if episode is not None:
        result = analyze(journal, episode, None, LIVE_BEFORE, LIVE_AFTER)
        keys = {item.event.key for item in result.evidence}
        if not result.hypotheses and keys.isdisjoint(DUMP_ERROR | {POWER, UNEXPECTED, REQUEST}):
            first_check = (
                "Сверьте время загрузки в списке со временем сбоя у клиента. Если нужный запуск был раньше, "
                "выберите его в поле «Эпизод». Если время совпадает, уточните, экран погас сразу "
                "или перед этим зависла картинка."
            )
            return replace(result, first_check=first_check)
        return result
    if journal.events and not error:
        error = "В прочитанных записях журнала «Система» эпизод запуска или выключения не найден."
    elif not error:
        error = "В журнале «Система» нет доступных записей."
    result = unavailable(journal, error)
    if journal.events:
        first_check = (
            "Проверьте, виден ли нужный запуск в журнале «Система» за дату сбоя. "
            "Если запись есть, ориентируйтесь на её дату. Если записей нет, уточните симптомы у клиента."
        )
    else:
        first_check = (
            "Откройте «Просмотр событий» → «Журналы Windows» → «Система». "
            "Если журнал открывается, повторите проверку. Если Windows отказывает в доступе, "
            "уточните права чтения журнала у администратора."
        )
    return replace(result, first_check=first_check)
