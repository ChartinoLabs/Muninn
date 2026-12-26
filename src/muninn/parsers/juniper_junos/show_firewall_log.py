"""Parse Junos 'show firewall log' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    insert,
    interface_name,
    output_lines,
    table_rows,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_firewall_log import (
        ShowFirewallLogResultWithNulls,
    )


class FirewallEvent(TypedDict):
    """One logged firewall action."""

    time: str
    filter: NotRequired[str]
    action: NotRequired[str]
    interface: NotRequired[str]
    protocol: NotRequired[str]
    source_address: NotRequired[str]
    destination_address: NotRequired[str]


class ShowFirewallLogResult(TypedDict):
    """Firewall events in display order."""

    log: list[FirewallEvent]


_FIELDS = (
    "time",
    "filter",
    "action",
    "interface",
    "protocol",
    "source_address",
    "destination_address",
)


def _event(header: str, line: str) -> FirewallEvent:
    tokens = list(re.finditer(r"\S+", line))
    if not re.fullmatch(r"\d+:\d\d:\d\d", tokens[0][0]) or len(tokens) < 2:
        raise ValueError(f"Invalid log row: {line}")
    if len(tokens) == len(_FIELDS):
        # A long interface name can push subsequent columns to the right.
        fields = dict(zip(_FIELDS, line.split(), strict=True))
    else:
        starts = [
            header.index(label)
            for label in (
                "Time",
                "Filter",
                "Action",
                "Interface",
                "Protocol",
                "Src",
                "Dest",
            )
        ]
        fields = {}
        for token in tokens:
            index = sum(start <= token.start() for start in starts) - 1
            insert(fields, _FIELDS[index], token[0], line)
    return cast(FirewallEvent, {k: v for k, v in fields.items() if populated(v)})


@register(OS.JUNIPER_JUNOS, "show firewall log")
class ShowFirewallLogParser(
    BaseParser[ShowFirewallLogResult, "ShowFirewallLogResultWithNulls"]
):
    """Parse firewall log entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFirewallLogResult:
        """Preserve repeated events even when their times coincide."""
        lines = output_lines(output, cls.command)
        if not re.fullmatch(r"Log\s*:", lines[0]):
            raise ValueError(f"Missing log header: {lines[0]}")
        events = []
        for line in table_rows(
            lines[1:], "Time Filter Action Interface Protocol Src Addr Dest Addr"
        ):
            event = _event(lines[1], line)
            if "interface" in event:
                event["interface"] = interface_name(event["interface"])
            events.append(event)
        return {"log": events}
