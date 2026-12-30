"""Parser for 'show jobs all' command on Palo Alto PAN-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_jobs_all import ShowJobsAllResultWithNulls


JobId = Annotated[str, SchemaDoc("Job ID.")]


class ShowJobsAllEntry(TypedDict):
    """Schema for a single job entry."""

    enqueued: str
    dequeued: NotRequired[str]
    position_in_q: NotRequired[int]
    job_type: str
    status: str
    result: NotRequired[str]
    completed: NotRequired[str]


ShowJobsAllResult = dict[JobId, ShowJobsAllEntry]


@register(OS.PALOALTO_PANOS, "show jobs all")
class ShowJobsAllParser(BaseParser[ShowJobsAllResult, "ShowJobsAllResultWithNulls"]):
    """Parser for 'show jobs all' command on Palo Alto PAN-OS.

    Parses the tabular job listing into a dict-of-dicts keyed by job ID.
    Each entry contains the enqueued timestamp, job type, status, result,
    and completed time.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    # Match lines like:
    # 2016/04/28 03:05:24        2341      FqdnRefresh       FIN     OK 03:05:41
    _JOB_LINE = re.compile(
        r"^(?P<enqueued>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})"
        r"\s+(?P<id>\d+)"
        r"\s+(?P<type>\S+)"
        r"\s+(?P<status>\S+)"
        r"\s+(?P<result>\S+)"
        r"(?:\s+(?P<completed>\S+))?"
    )

    _QUEUE_HEADER = re.compile(
        r"Enqueued\s+Dequeued\s+ID\s+PositionInQ\s+Type\s+Status\s+Result\s+Completed"
    )
    _QUEUE_JOB = re.compile(
        r"(?P<enqueued>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})"
        r"(?:\s+(?P<dequeued>\d{2}:\d{2}:\d{2}|--?|N/A))?"
        r"\s+(?P<id>\d+)(?:\s+(?P<position>\d+|--?|N/A))?"
        r"\s+(?P<type>\S+)\s+(?P<status>\S+)"
        r"(?:\s+(?P<result>(?!\d{2}:\d{2}:\d{2})\S+))?"
        r"(?:\s+(?P<completed>\d{2}:\d{2}:\d{2}|--?|N/A))?"
    )

    @classmethod
    def _queued_jobs(cls, lines: list[str]) -> ShowJobsAllResult:
        result: ShowJobsAllResult = {}
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            match = cls._QUEUE_JOB.fullmatch(line)
            if not match or match["id"] in result:
                raise ValueError(f"Invalid or repeated job: {line}")
            entry = ShowJobsAllEntry(
                enqueued=match["enqueued"],
                job_type=match["type"],
                status=match["status"],
            )
            if populated(match["dequeued"]):
                entry["dequeued"] = match["dequeued"]
            if populated(match["position"]):
                entry["position_in_q"] = int(match["position"])
            if populated(match["result"]):
                entry["result"] = match["result"]
            if populated(match["completed"]):
                entry["completed"] = match["completed"]
            result[match["id"]] = entry
        if not result:
            raise ValueError("No job entries found in output")
        return result

    @classmethod
    def parse(cls, output: str) -> ShowJobsAllResult:
        """Parse 'show jobs all' output on PAN-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Dict of job entries keyed by job ID string.

        Raises:
            ValueError: If no job entries are found in the output.
        """
        lines = [line.strip() for line in cli_lines(output, "show jobs all")]
        if lines and cls._QUEUE_HEADER.fullmatch(lines[0]):
            return cls._queued_jobs(lines[1:])
        result: ShowJobsAllResult = {}

        for line in output.splitlines():
            match = cls._JOB_LINE.match(line.strip())
            if not match:
                continue

            job_id = match.group("id")
            entry = ShowJobsAllEntry(
                enqueued=match.group("enqueued"),
                job_type=match.group("type"),
                status=match.group("status"),
                result=match.group("result"),
            )

            completed = match.group("completed")
            if completed:
                entry["completed"] = completed

            result[job_id] = entry

        if not result:
            msg = "No job entries found in output"
            raise ValueError(msg)

        return result
