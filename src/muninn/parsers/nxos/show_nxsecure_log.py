"""Parse 'show nxsecure log' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines
from muninn.parsers.nxos._routing import MISSING, fields, present, row_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nxsecure_log import ShowNxsecureLogResultWithNulls


class Event(TypedDict):
    """Time, mode, and process of a policy event."""

    sno: int
    time: NotRequired[str]
    mode: NotRequired[str]
    process: NotRequired[str]


class ShowNxsecureLogResult(TypedDict):
    """Policy details and event history in display order."""

    policy_id: str
    policy_name: NotRequired[str]
    policy_severity: NotRequired[str]
    policy_event: NotRequired[str]
    history_limit: NotRequired[int]
    events: NotRequired[list[Event]]


_DETAILS = (
    r"Policy Id\s*:\s*(?P<policy_id>\S+)",
    r"Policy Name\s*:\s*(?P<policy_name>.+)",
    r"Policy Severity\s*:\s*(?P<policy_severity>.+)",
    r"Policy Event\s*:\s*(?P<policy_event>.+)",
)
_HISTORY = re.compile(rf"Policy Event History\(last (\d+|{MISSING}) events\):")
_EVENT = re.compile(
    r"(?P<sno>\d+)\s+(?P<time>\d+:\d+:\d+\.\d+\s+\S+\s+\S+\s+\S+\s+\d+\s+\d{4}"
    rf"|{MISSING})(?:\s+(?P<mode>(?i:not set)|\S+)(?:\s+(?P<process>.+))?)?"
)


def _events(rows: list[str]) -> list[Event]:
    if not rows or " ".join(rows[0].split()) != "SNo Time Mode Process":
        raise ValueError(f"Expected policy log columns: {rows[:1]}")
    events: list[Event] = []
    process_start = rows[0].index("Process")
    for row in rows[1:]:
        if not (match := _EVENT.fullmatch(row)):
            raise ValueError(f"Invalid policy event: {row}")
        event = cast(Event, row_fields(match, sno=int))
        # Data cells start two spaces before the corresponding headings.
        if match.start("mode") >= process_start - 2:
            event.pop("mode", None)
            process = row[match.start("mode") :]
            if present(process):
                event["process"] = process
        events.append(event)
    return events


@register(
    OS.CISCO_NXOS,
    r"show nxsecure log (?P<policy_id>[^|\s]+)",
    doc_template="show nxsecure log <policy-id>",
)
class ShowNxsecureLogParser(
    BaseParser[ShowNxsecureLogResult, "ShowNxsecureLogResultWithNulls"]
):
    """Parse 'show nxsecure log' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNxsecureLogResult:
        """Parse 'show nxsecure log' output."""
        rows = list(lines(output, r"show nxsecure log \S+"))
        for index, row in enumerate(rows):
            if match := _HISTORY.fullmatch(row):
                result = cast(ShowNxsecureLogResult, fields(rows[:index], _DETAILS))
                if present(match[1]):
                    result["history_limit"] = int(match[1])
                result["events"] = _events(rows[index + 1 :])
                break
        else:
            result = cast(ShowNxsecureLogResult, fields(rows, _DETAILS))
        if "policy_id" not in result:
            raise ValueError("Missing policy ID")
        return result
