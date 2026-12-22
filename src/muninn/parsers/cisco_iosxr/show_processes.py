"""Parse IOS-XR show processes."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._process_locations import process_locations
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_processes import ProcessesWithNulls

ThreadId = Annotated[str, SchemaDoc("Thread ID.")]
NodeLocation = Annotated[str, SchemaDoc("Node location.")]
JobId = Annotated[str, SchemaDoc("Job ID.")]


class Thread(TypedDict):
    """Thread scheduling details."""

    stack: str
    priority: int
    state: str
    name: str
    rt_priority: int


class Job(TypedDict, total=False):
    """Process attributes and threads."""

    pid: int
    process_name: str
    executable_path: str
    instance: int
    args: str
    version_id: str
    respawn: str
    respawn_count: int
    last_started: str
    process_state: str
    package_state: str
    started_on_config: str
    registered_items: list[str]
    process_group: str
    core: str
    max_core: int
    level: int
    mandatory: str
    maint_mode_proc: str
    placement: str
    startup_path: str
    ready_seconds: float
    available_seconds: float
    cpu_user: float
    cpu_kernel: float
    cpu_total: float
    threads: dict[ThreadId, Thread]


class Processes(TypedDict, total=False):
    """Process information by job ID."""

    locations: dict[NodeLocation, "Processes"]
    jobs: dict[JobId, Job]


_TEXT: dict[
    str,
    Literal[
        "process_name",
        "executable_path",
        "version_id",
        "respawn",
        "last_started",
        "process_state",
        "package_state",
        "started_on_config",
        "process_group",
        "core",
        "mandatory",
        "maint_mode_proc",
        "placement",
        "startup_path",
    ],
] = {
    "Process name": "process_name",
    "Executable path": "executable_path",
    "Version ID": "version_id",
    "Respawn": "respawn",
    "Last started": "last_started",
    "Process state": "process_state",
    "Package state": "package_state",
    "Started on config": "started_on_config",
    "Process group": "process_group",
    "core": "core",
    "Mandatory": "mandatory",
    "MaintModeProc": "maint_mode_proc",
    "Placement": "placement",
    "startup_path": "startup_path",
}
_NUMBERS: dict[
    str, Literal["pid", "instance", "respawn_count", "max_core", "level"]
] = {
    "PID": "pid",
    "Instance #": "instance",
    "Respawn count": "respawn_count",
    "Max. core": "max_core",
    "Level": "level",
}


def _attribute(job: Job, label: str, value: str) -> None:
    if value.lower() in {"", "none", "n/a", "-"}:
        return
    if label in _TEXT:
        job[_TEXT[label]] = value
    elif label == "Args":
        job["args"] = f"{job.get('args', '')} {value}".strip()
    elif label == "Registered item(s)":
        job.setdefault("registered_items", []).append(value)
    elif label in _NUMBERS:
        job[_NUMBERS[label]] = int(value)
    elif label == "Ready":
        job["ready_seconds"] = float(value.removesuffix("s"))
    elif label == "Available":
        job["available_seconds"] = float(value.removesuffix("s"))
    elif label == "Process cpu time":
        m = re.fullmatch(r"(\S+) user, (\S+) kernel, (\S+) total", value)
        if not m:
            raise ValueError(f"Invalid process CPU times: {value}")
        job.update(cpu_user=float(m[1]), cpu_kernel=float(m[2]), cpu_total=float(m[3]))


def _thread(line: str, jobs: dict[str, Job]) -> None:
    jid, tid, stack, priority, state, rest = line.split(maxsplit=5)
    name, rt = rest.rsplit(maxsplit=1)
    threads = jobs.setdefault(jid, {}).setdefault("threads", {})
    if not tid.isdigit() or tid in threads:
        raise ValueError(f"Invalid or repeated thread: {line}")
    threads[tid] = Thread(
        stack=stack, priority=int(priority), state=state, name=name, rt_priority=int(rt)
    )


def _job_lines(output: str) -> Iterator[str]:
    continuation = ""
    for raw in output.splitlines():
        line = raw.strip()
        if (
            continuation
            and raw[:1].isspace()
            and line
            and ":" not in line
            and not line.startswith(("JID ", "------"))
        ):
            yield f"{continuation}: {line}"
            continue
        label, _, _ = line.partition(":")
        continuation = label if label in {"Args", "Registered item(s)"} else ""
        yield line


@register(
    OS.CISCO_IOSXR,
    r"show processes"
    r"(?: (?P<process>(?!(?:memory|cpu|blocked|location)(?: |$))[\w.-]+))?"
    r"(?: location (?P<location>\S+))?",
    doc_template="show processes [<process>] [location <location>]",
)
class ShowProcessesParser(BaseParser[Processes, "ProcessesWithNulls"]):
    """Parse show processes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Processes:
        """Read IOS-XR processes output."""
        prefix, locations = process_locations(output)
        result: Processes = {} if prefix is None else cls._parse_jobs(prefix)
        if locations:
            result["locations"] = {
                name: cls._parse_jobs(body) for name, body in locations.items()
            }
        return result

    @staticmethod
    def _parse_jobs(output: str) -> Processes:
        jobs: dict[str, Job] = {}
        job: Job | None = None
        header = False
        for raw in _job_lines(output):
            line = raw.strip()
            label, _, value = line.partition(":")
            if label == "Job Id":
                header = False
                jid = value.strip()
                if not jid.isdigit() or jid in jobs:
                    raise ValueError(f"Invalid or duplicate job: {line}")
                job = jobs[jid] = {}
            elif line.split()[:3] == ["JID", "TID", "Stack"]:
                header = True
            elif header and re.match(r"\d+(?:\s|$)", line):
                _thread(line, jobs)
            elif job is not None:
                _attribute(job, label, value.strip())
        if (not jobs and not header) or not all(jobs.values()):
            raise ValueError("Missing process data")
        return {"jobs": jobs}
