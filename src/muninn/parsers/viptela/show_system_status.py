"""Parse ``show system status`` on Cisco SD-WAN controllers (Viptela OS)."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_system_status import ShowSystemStatusResultWithNulls

MountPoint = Annotated[str, SchemaDoc("File system mount point.")]


class LoadAverage(TypedDict):
    """Run-queue load averages."""

    one_minute: float
    five_minutes: float
    fifteen_minutes: float


class Memory(TypedDict):
    """Memory usage in kB."""

    total_kb: int
    used_kb: int
    free_kb: int
    buffers_kb: NotRequired[int]
    cache_kb: NotRequired[int]


class Disk(TypedDict):
    """One file system from a usage table, sizes in MB."""

    section: NotRequired[str]
    filesystem: NotRequired[str]
    size_mb: int
    used_mb: int
    available_mb: int
    use_percent: int


class ShowSystemStatusResult(TypedDict):
    """Software, health, resource use and identity of the controller."""

    controller_compatibility: NotRequired[str]
    testbed_mode: NotRequired[str]
    engineering_signed: NotRequired[bool]
    version: NotRequired[str]
    build: NotRequired[int]
    logging_to_host: NotRequired[bool]
    logging_to_disk: NotRequired[bool]
    system_state: NotRequired[str]
    system_state_detail: NotRequired[str]
    fips_state: NotRequired[str]
    last_reboot: NotRequired[str]
    cpu_reported_reboot: NotRequired[str]
    boot_loader_version: NotRequired[str]
    uptime: NotRequired[str]
    current_time: NotRequired[str]
    hypervisor_type: NotRequired[str]
    cloud_hosted_instance: NotRequired[bool]
    load_average: NotRequired[LoadAverage]
    processes_total: NotRequired[int]
    cpu_count: NotRequired[int]
    cpu_control_count: NotRequired[int]
    cpu_data_count: NotRequired[int]
    cpu_user_percent: NotRequired[float]
    cpu_system_percent: NotRequired[float]
    cpu_idle_percent: NotRequired[float]
    memory: NotRequired[Memory]
    disks: NotRequired[dict[MountPoint, Disk]]
    personality: NotRequired[str]
    model_name: NotRequired[str]
    device_role: NotRequired[str]
    services: NotRequired[list[str]]
    vmanaged: NotRequired[bool]
    commit_pending: NotRequired[bool]
    configuration_template: NotRequired[str]
    policy_template: NotRequired[str]
    policy_template_version: NotRequired[str]
    chassis_serial_number: NotRequired[str]


_LABEL_RE = re.compile(r"^(?P<label>[A-Za-z][A-Za-z .-]*?):\s+(?P<value>.*?)\s*$")
_LOAD_RE = re.compile(
    r"1 minute: (?P<one>[\d.]+), 5 minutes: (?P<five>[\d.]+), "
    r"15 minutes: (?P<fifteen>[\d.]+)"
)
_CPU_RE = re.compile(
    r"(?P<user>[\d.]+)% user,\s+(?P<system>[\d.]+)% system,\s+(?P<idle>[\d.]+)% idle"
)
_MEMORY_RE = re.compile(
    r"(?P<total>\d+)K total,\s+(?P<used>\d+)K used,\s+(?P<free>\d+)K free"
)
_BUFFERS_RE = re.compile(r"^\s+(?P<buffers>\d+)K buffers,\s+(?P<cache>\d+)K cache\s*$")
_DISK_RE = re.compile(
    r"^(?:(?P<section>[A-Za-z][A-Za-z ]*? usage):)?\s+(?:(?P<fs>/\S+)\s+)?"
    r"(?P<size>\d+)M\s+(?P<used>\d+)M\s+(?P<avail>\d+)M\s+(?P<pct>\d+)%?\s+(?P<mount>/\S*)\s*$"
)
_HEADING_RE = re.compile(r"^(?P<section>[A-Za-z][A-Za-z ]*? usage):\s+Filesystem\b")
_FLAGS = {"vManaged", "Commit pending", "Cloud Hosted Instance"}
# Values the device prints when a field has nothing to show.
_EMPTY = {"", "None", ".", "-", "--", "N/A", "Not Applicable", "Not applicable"}


def _state(result: ShowSystemStatusResult, value: str) -> None:
    state, _, detail = value.partition(".")
    result["system_state"] = state.strip()
    if detail.strip():
        result["system_state_detail"] = detail.strip()


def _load(result: ShowSystemStatusResult, value: str) -> None:
    if match := _LOAD_RE.search(value):
        result["load_average"] = LoadAverage(
            one_minute=float(match["one"]),
            five_minutes=float(match["five"]),
            fifteen_minutes=float(match["fifteen"]),
        )


def _total(value: str) -> int | None:
    match = re.match(r"(\d+) total", value)
    return int(match[1]) if match else None


def _processes(result: ShowSystemStatusResult, value: str) -> None:
    if (total := _total(value)) is not None:
        result["processes_total"] = total


def _cpus(result: ShowSystemStatusResult, value: str) -> None:
    if (total := _total(value)) is not None:
        result["cpu_count"] = total
    if match := re.search(r"(\d+) control,\s+(\d+) data", value):
        result["cpu_control_count"] = int(match[1])
        result["cpu_data_count"] = int(match[2])


def _cpu_states(result: ShowSystemStatusResult, value: str) -> None:
    if match := _CPU_RE.search(value):
        result["cpu_user_percent"] = float(match["user"])
        result["cpu_system_percent"] = float(match["system"])
        result["cpu_idle_percent"] = float(match["idle"])


def _memory(result: ShowSystemStatusResult, value: str) -> None:
    if match := _MEMORY_RE.search(value):
        result["memory"] = Memory(
            total_kb=int(match["total"]),
            used_kb=int(match["used"]),
            free_kb=int(match["free"]),
        )


def _disk(match: re.Match[str], section: str) -> Disk:
    disk = Disk(
        size_mb=int(match["size"]),
        used_mb=int(match["used"]),
        available_mb=int(match["avail"]),
        use_percent=int(match["pct"]),
    )
    if match["fs"]:
        disk["filesystem"] = match["fs"]
    if section:
        disk["section"] = section
    return disk


def _build(result: ShowSystemStatusResult, value: str) -> None:
    if value.isdigit():
        result["build"] = int(value)


_HANDLERS: dict[str, Callable[[ShowSystemStatusResult, str], None]] = {
    "Controller Compatibility": lambda r, v: r.update(controller_compatibility=v),
    "Testbed mode": lambda r, v: r.update(testbed_mode=v),
    "Version": lambda r, v: r.update(version=v),
    "Build": _build,
    "System state": _state,
    "System FIPS state": lambda r, v: r.update(fips_state=v),
    "Last reboot": lambda r, v: r.update(last_reboot=v),
    "CPU-reported reboot": lambda r, v: r.update(cpu_reported_reboot=v),
    "Boot loader version": lambda r, v: r.update(boot_loader_version=v),
    "System uptime": lambda r, v: r.update(uptime=v),
    "Current time": lambda r, v: r.update(current_time=v),
    "Hypervisor Type": lambda r, v: r.update(hypervisor_type=v),
    "Cloud Hosted Instance": lambda r, v: r.update(
        cloud_hosted_instance=v.lower() == "true"
    ),
    "Load average": _load,
    "Processes": _processes,
    "CPU allocation": _cpus,
    "CPU states": _cpu_states,
    "Memory usage": _memory,
    "Personality": lambda r, v: r.update(personality=v),
    "Model name": lambda r, v: r.update(model_name=v),
    "Device role": lambda r, v: r.update(device_role=v),
    "vManaged": lambda r, v: r.update(vmanaged=v.lower() == "true"),
    "Commit pending": lambda r, v: r.update(commit_pending=v.lower() == "true"),
    "Configuration template": lambda r, v: r.update(configuration_template=v),
    "Policy template": lambda r, v: r.update(policy_template=v),
    "Policy template version": lambda r, v: r.update(policy_template_version=v),
    "Chassis serial number": lambda r, v: r.update(chassis_serial_number=v),
}


def _property(result: ShowSystemStatusResult, label: str, value: str) -> None:
    if label == "Services" and value == "None":
        result["services"] = []
    elif value in _EMPTY:
        return
    elif label == "Services":
        result["services"] = [service.strip() for service in value.split(",")]
    elif label in _FLAGS and value.lower() not in {"true", "false"}:
        return
    elif handler := _HANDLERS.get(label):
        handler(result, value)


@register(OS.CISCO_IOSXE, "show sdwan system status")
@register(OS.CISCO_VIPTELA, "show system status")
class ShowSystemStatusParser(
    BaseParser[ShowSystemStatusResult, "ShowSystemStatusResultWithNulls"]
):
    """Read the version, state, uptime, CPU, memory, disks and identity."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemStatusResult:
        """Walk the labelled lines, the memory continuation and the disk tables."""
        result = ShowSystemStatusResult()
        section = ""
        for line in output.splitlines():
            if match := re.match(
                r"System logging to (host|disk)\s.*is (enabled|disabled)\b", line, re.I
            ):
                enabled = match[2].lower() == "enabled"
                result[
                    "logging_to_host"
                    if match[1].lower() == "host"
                    else "logging_to_disk"
                ] = (  # type: ignore[literal-required]
                    enabled
                )
            elif match := _HEADING_RE.match(line):
                section = match["section"]
            elif match := _DISK_RE.match(line):
                section = match["section"] or section
                result.setdefault("disks", {})[match["mount"]] = _disk(match, section)
            elif (match := _BUFFERS_RE.match(line)) and "memory" in result:
                result["memory"]["buffers_kb"] = int(match["buffers"])
                result["memory"]["cache_kb"] = int(match["cache"])
            elif match := re.match(r"Engineering Signed\s+(True|False)\b", line):
                result["engineering_signed"] = match[1] == "True"
            elif match := _LABEL_RE.match(line):
                _property(result, match["label"].strip(), match["value"])
        if "version" not in result and "personality" not in result:
            raise ValueError("No system status in the output")
        return result
