"""Parse IOS-XR show processes blocked."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._process_locations import process_locations
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_processes_blocked import BlockedJobsWithNulls

NodeLocation = Annotated[str, SchemaDoc("Node location.")]
JobId = Annotated[str, SchemaDoc("Job ID.")]
ThreadId = Annotated[str, SchemaDoc("Thread ID.")]


class BlockedThread(TypedDict):
    """One blocked thread."""

    pid: int
    process_name: str
    state: str
    time_in_state: str
    blocked_on_pid: int
    blocked_on_process: str


class BlockedJobs(TypedDict, total=False):
    """Threads by job and thread ID."""

    locations: dict[NodeLocation, "BlockedJobs"]
    jobs: dict[JobId, dict[ThreadId, BlockedThread]]


@register(OS.CISCO_IOSXR, "show processes blocked")
class ShowProcessesBlockedParser(BaseParser[BlockedJobs, "BlockedJobsWithNulls"]):
    """Parse show processes blocked."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> BlockedJobs:
        """Read IOS-XR processes blocked output."""
        prefix, locations = process_locations(output)
        result: BlockedJobs = {} if prefix is None else cls._parse_jobs(prefix)
        if locations:
            result["locations"] = {
                name: cls._parse_jobs(body) for name, body in locations.items()
            }
        return result

    @staticmethod
    def _parse_jobs(output: str) -> BlockedJobs:
        jobs: dict[str, dict[str, BlockedThread]] = {}
        header = False
        for line in output.splitlines():
            if (
                line.split()
                == "Jid Pid Tid ProcessName State TimeInState Blocked-on".split()
            ):
                header = True
            elif header and re.match(r"^\s*\d+(?:\s|$)", line):
                jid, pid, tid, rest = line.split(maxsplit=3)
                match = re.fullmatch(
                    r"(.+?)\s+(\S+)\s+(\S+)\s+(\d+)\s+(.+)", rest.strip()
                )
                if not match:
                    raise ValueError(f"Malformed blocked thread: {line}")
                name, state, duration, target, process = match.groups()
                threads = jobs.setdefault(jid, {})
                if tid in threads or not tid.isdigit():
                    raise ValueError(f"Invalid or duplicate thread: {line}")
                threads[tid] = BlockedThread(
                    pid=int(pid),
                    process_name=name,
                    state=state,
                    time_in_state=duration,
                    blocked_on_pid=int(target),
                    blocked_on_process=process,
                )
        if not header:
            raise ValueError("No blocked process table")
        return {"jobs": jobs}
