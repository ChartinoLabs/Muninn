"""Parse named IOS-XE telemetry receiver details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_receiver_name import (
        ShowTelemetryReceiverNameResultWithNulls,
    )

ReceiverName = Annotated[str, SchemaDoc("Telemetry receiver name.")]


class ReceiverDetail(TypedDict):
    """Settings and current state of one telemetry receiver."""

    profile: NotRequired[str]
    state: str
    state_description: NotRequired[str]
    status: NotRequired[str]
    last_state_change: NotRequired[str]
    type: NotRequired[str]
    protocol: NotRequired[str]
    host: NotRequired[str]
    port: NotRequired[int]
    proxy_host: NotRequired[str]
    proxy_port: NotRequired[int]


class ShowTelemetryReceiverNameResult(TypedDict):
    """Receivers keyed by name."""

    receivers: dict[ReceiverName, ReceiverDetail]


_LABELS = {
    "Profile": "profile",
    "State": "state",
    "State Description": "state_description",
    "Status": "status",
    "Last State Change": "last_state_change",
    "Type": "type",
    "Protocol": "protocol",
    "Host": "host",
    "Port": "port",
    "Proxy Host": "proxy_host",
    "Proxy Port": "proxy_port",
}


def receiver_lines(output: str) -> list[str]:
    """Rejoin a long receiver name when the next column starts on a new line."""
    rows: list[str] = []
    wrap_at = 0
    for line in cli_lines(output, aligned=True):
        header = re.match(
            r"\s*(?:Subscription ID\s+)?Name\s+(?=Index|Type|Last State Change)", line
        )
        if header:
            wrap_at = header.end()
        elif (
            wrap_at
            and len(line) - len(line.lstrip()) == wrap_at
            and len(rows[-1]) >= wrap_at - 1
            and re.fullmatch(r"\s*(?:\d+\s+)?[^\s-]\S*", rows[-1])
        ):
            rows[-1] += " " + line.lstrip()
            continue
        rows.append(line)
    return [row.lstrip() for row in rows]


@register(
    OS.CISCO_IOSXE,
    r"show telemetry receiver name (?P<name>[^\s|]+)",
    doc_template="show telemetry receiver name <name>",
)
class ShowTelemetryReceiverNameParser(
    BaseParser[
        ShowTelemetryReceiverNameResult, "ShowTelemetryReceiverNameResultWithNulls"
    ]
):
    """Parse named IOS-XE telemetry receiver details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryReceiverNameResult:
        """Keep invalid receivers even when the host is blank."""
        result = ShowTelemetryReceiverNameResult(receivers={})
        for header, lines in blocks(cli_lines(output), r"Name:\s+(\S+)"):
            fields = labeled_fields(lines, _LABELS, {"port", "proxy_port"})
            if "state" not in fields:
                raise ValueError(f"Missing receiver state: {header[0]}")
            add(result["receivers"], header[1], cast(ReceiverDetail, fields), header[0])
        if not result["receivers"]:
            raise ValueError("Missing receivers")
        return result
