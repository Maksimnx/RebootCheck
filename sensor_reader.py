"""Получение локальной телеметрии штатными средствами Windows и драйвера."""

import ctypes as ct
import json
import math
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Thread

POLL_SECONDS = 2.0
SYSTEM_DIRECTORY = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
POWER_SHELL = SYSTEM_DIRECTORY / "WindowsPowerShell" / "v1.0" / "powershell.exe"
SOURCES = {"nvml", "acpi", "wmi", "wmi-nvidia", "wmi-amd", "wmi-intel"}
COMPONENTS = {"cpu", "gpu", "zone"}


@dataclass(frozen=True)
class Temperature:
    component: str
    index: int
    source: str
    celsius: float
    limit: float | None = None


@dataclass(frozen=True)
class Readings:
    cpu_load: float | None = None
    gpu_load: float | None = None
    temperatures: tuple[Temperature, ...] = ()


def read_number(value: object, minimum: float, maximum: float) -> float | None:
    if type(value) not in {int, float} or not minimum <= value <= maximum:
        return None
    return round(value, 1) if math.isfinite(value) else None


def read_cpu_times() -> tuple[int, int] | None:
    idle, kernel, user = ct.c_uint64(), ct.c_uint64(), ct.c_uint64()
    if os.name != "nt" or not ct.windll.kernel32.GetSystemTimes(ct.byref(idle), ct.byref(kernel), ct.byref(user)):
        return None
    return idle.value, kernel.value + user.value


def calculate_cpu_load(old: tuple[int, int] | None, new: tuple[int, int] | None) -> float | None:
    if old is None or new is None or new[1] <= old[1]:
        return None
    return read_number(100 * (1 - (new[0] - old[0]) / (new[1] - old[1])), 0, 100)


CIM_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
while (Get-Process -Id {parent_id} -ErrorAction Ignore) {{
    $engines = Get-CimInstance -ClassName Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine
    $load = $engines | Group-Object -Property {{ $_.Name -replace '^pid_[0-9]+_', '' }} |
        ForEach-Object {{ ($_.Group | Measure-Object UtilizationPercentage -Sum).Sum }} |
        Measure-Object -Maximum
    $zones = @(Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature |
        Sort-Object InstanceName)
    $monitor = @(Get-CimInstance -Namespace root\LibreHardwareMonitor -ClassName Sensor -Filter "SensorType='Temperature'")
    if (!$monitor) {{
        $monitor = @(Get-CimInstance -Namespace root\OpenHardwareMonitor -ClassName Sensor -Filter "SensorType='Temperature'")
    }}
    $temperatures = @(
        for ($index = 0; $index -lt $zones.Count; $index++) {{
            @{{component='zone'; index=$index; source='acpi';
               celsius=[math]::Round($zones[$index].CurrentTemperature / 10 - 273.15, 1);
               limit=[math]::Round($zones[$index].CriticalTripPoint / 10 - 273.15, 1)}}
        }}
        $monitor | Where-Object {{ $null -ne $_.Value }} | Group-Object Parent | ForEach-Object {{
            if ($_.Name -match '^/(intelcpu|amdcpu|cpu|gpu-nvidia|gpu-amd|gpu-intel|nvidiagpu|atigpu)/([0-9]+)$') {{
                $hardwareType = $Matches[1]
                $index = [int]$Matches[2]
                $component = if ($hardwareType -like '*cpu') {{ 'cpu' }} else {{ 'gpu' }}
                $source = switch ($hardwareType) {{
                    {{ $_ -in 'gpu-nvidia','nvidiagpu' }} {{ 'wmi-nvidia' }}
                    {{ $_ -in 'gpu-amd','atigpu' }} {{ 'wmi-amd' }}
                    'gpu-intel' {{ 'wmi-intel' }}
                    default {{ 'wmi' }}
                }}
                @{{component=$component; index=$index; source=$source;
                   celsius=($_.Group | Measure-Object Value -Maximum).Maximum}}
            }}
        }}
    )
    $gpu = $null
    if ($load.Count -gt 0 -and $null -ne $load.Maximum) {{
        $gpu = [math]::Min(100, $load.Maximum)
    }}
    [Console]::WriteLine((@{{gpu_load=$gpu; temperatures=$temperatures}} | ConvertTo-Json -Depth 4 -Compress))
    Start-Sleep -Seconds 2
}}
"""


def parse_temperature(data: object) -> Temperature | None:
    if not isinstance(data, dict):
        return None
    component, index, source = data.get("component"), data.get("index"), data.get("source")
    celsius = read_number(data.get("celsius"), -35, 150)
    limit = read_number(data.get("limit"), 45, 150)
    if (celsius is None or type(index) is not int or not 0 <= index < 64
            or not isinstance(component, str) or component not in COMPONENTS
            or not isinstance(source, str) or source not in SOURCES):
        return None
    return Temperature(component, index, source, celsius, limit)


def parse_readings(data: dict[str, object]) -> Readings:
    values = data.get("temperatures")
    temperatures = tuple(filter(None, map(parse_temperature, values[:64]))) if isinstance(values, list) else ()
    return Readings(read_number(data.get("cpu_load"), 0, 100),
                    read_number(data.get("gpu_load"), 0, 100), temperatures)


class NvmlLoad(ct.Structure):
    _fields_ = [("gpu", ct.c_uint), ("memory", ct.c_uint)]


def get_nvml() -> ct.CDLL | None:
    program_files = Path(os.environ.get("ProgramW6432", r"C:\Program Files"))
    locations = (SYSTEM_DIRECTORY / "nvml.dll", program_files / "NVIDIA Corporation" / "NVSMI" / "nvml.dll")
    for location in locations:
        if location.is_file():
            try:
                return ct.CDLL(str(location))
            except OSError:
                continue
    return None


def read_nvml(library: ct.CDLL, count: int) -> Readings:
    temperatures = []
    loads = []
    for index in range(min(count, 32)):
        handle, raw, limit = ct.c_void_p(), ct.c_uint(), ct.c_uint()
        if library.nvmlDeviceGetHandleByIndex_v2(ct.c_uint(index), ct.byref(handle)):
            continue
        if not library.nvmlDeviceGetTemperature(handle, ct.c_uint(0), ct.byref(raw)):
            critical = getattr(library, "nvmlDeviceGetTemperatureThreshold", None)
            shutdown_limit = None
            if critical is not None and not critical(handle, ct.c_uint(0), ct.byref(limit)):
                shutdown_limit = read_number(limit.value, 45, 150)
            if (temperature := read_number(raw.value, -35, 150)) is not None:
                temperatures.append(Temperature("gpu", index, "nvml", temperature, shutdown_limit))
        load = NvmlLoad()
        get_load = getattr(library, "nvmlDeviceGetUtilizationRates", None)
        if get_load is not None and not get_load(handle, ct.byref(load)) and load.gpu <= 100:
            loads.append(load.gpu)
    return Readings(gpu_load=max(loads, default=None), temperatures=tuple(temperatures))


class SensorReader:
    """Свежие данные драйверов поступают отдельно от записи журнала."""

    def __init__(self) -> None:
        self.cpu_times = read_cpu_times()
        self.nvidia = self.cim = Readings()
        self.seen_nvidia = self.nvidia
        self.seen_cim = self.cim
        self.stop = Event()
        self.cim_process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        Thread(target=self.poll_nvml, daemon=True).start()
        if os.name != "nt":
            return
        script = CIM_SCRIPT.format(parent_id=os.getpid())
        try:
            self.cim_process = subprocess.Popen(
                [str(POWER_SHELL), "-NoProfile", "-NonInteractive", "-Command", script],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except OSError:
            return
        Thread(target=self.poll_cim, daemon=True).start()

    def poll_cim(self) -> None:
        process = self.cim_process
        if process is None or process.stdout is None:
            return
        for line in process.stdout:
            try:
                data = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            if isinstance(data, dict):
                self.cim = parse_readings(data)

    def poll_nvml(self) -> None:
        library = get_nvml()
        if library is None or not hasattr(library, "nvmlInit_v2") or library.nvmlInit_v2():
            return
        try:
            count = ct.c_uint()
            if not library.nvmlDeviceGetCount_v2(ct.byref(count)):
                while not self.stop.is_set():
                    self.nvidia = read_nvml(library, count.value)
                    self.stop.wait(POLL_SECONDS)
        except (AttributeError, OSError):
            return
        finally:
            library.nvmlShutdown()

    def read(self) -> Readings:
        new_cpu_times = read_cpu_times()
        cpu_load = calculate_cpu_load(self.cpu_times, new_cpu_times)
        self.cpu_times = new_cpu_times
        nvidia, cim = self.nvidia, self.cim
        fresh_nvidia = nvidia if nvidia is not self.seen_nvidia else Readings()
        fresh_cim = cim if cim is not self.seen_cim else Readings()
        self.seen_nvidia, self.seen_cim = nvidia, cim
        gpu_loads = (load for load in (fresh_nvidia.gpu_load, fresh_cim.gpu_load) if load is not None)
        return Readings(cpu_load, max(gpu_loads, default=None),
                        fresh_nvidia.temperatures + fresh_cim.temperatures)

    def close(self) -> None:
        self.stop.set()
        process = self.cim_process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
            except ProcessLookupError:
                return
