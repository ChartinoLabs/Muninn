"""Parse IOS-XR show processes memory detail."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._process_locations import process_locations
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_processes_memory_detail import MemoryWithNulls

NodeLocation = Annotated[str, SchemaDoc("Node location.")]
JobId = Annotated[str, SchemaDoc("Job ID.")]


class ProcessMemory(TypedDict):
    """Memory sizes with the displayed units."""

    pid: NotRequired[int]
    text: str
    data: str
    stack: str
    dynamic: str
    dynamic_limit: str
    shared_total: str
    physical_total: str
    process: str


class Memory(TypedDict, total=False):
    """Memory usage by job ID."""

    locations: dict[NodeLocation, "Memory"]
    jobs: dict[JobId, ProcessMemory]


@register(OS.CISCO_IOSXR, "show processes memory detail")
class ShowProcessesMemoryDetailParser(BaseParser[Memory, "MemoryWithNulls"]):
    """Parse show processes memory detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Memory:
        """Read IOS-XR processes memory detail output."""
        prefix, locations = process_locations(output)
        result: Memory = {} if prefix is None else cls._parse_jobs(prefix)
        if locations:
            result["locations"] = {
                name: cls._parse_jobs(body) for name, body in locations.items()
            }
        return result

    @staticmethod
    def _parse_jobs(output: str) -> Memory:
        jobs: dict[str, ProcessMemory] = {}
        has_pid = None
        for line in output.splitlines():
            columns = line.split()
            if columns[:2] in (["JID", "Text"], ["JID", "PID"]):
                has_pid = columns[1] == "PID"
            elif has_pid is not None and columns and columns[0].isdigit():
                jid = columns.pop(0)
                if jid in jobs:
                    raise ValueError(f"Duplicate job {jid}")
                pid = int(columns.pop(0)) if has_pid and columns else None
                text, data, stack, dynamic, limit, shared, physical, name = " ".join(
                    columns
                ).split(maxsplit=7)
                job = ProcessMemory(
                    text=text,
                    data=data,
                    stack=stack,
                    dynamic=dynamic,
                    dynamic_limit=limit,
                    shared_total=shared,
                    physical_total=physical,
                    process=name,
                )
                if pid is not None:
                    job["pid"] = pid
                jobs[jid] = job
        if has_pid is None:
            raise ValueError("No process memory table")
        return {"jobs": jobs}
