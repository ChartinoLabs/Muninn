"""Parse Cisco ASA ``show service-policy``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add, named_blocks
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_service_policy import (
        ShowServicePolicyResultWithNulls,
    )


class TcpProxy(TypedDict, total=False):
    """Byte counters for the TCP proxy."""

    bytes_in_buffer: int
    bytes_dropped: int


class Inspection(TypedDict, total=False):
    """Inspection counters and optional TCP proxy statistics."""

    packets: int
    lock_fail: int
    drop: int
    reset_drop: int
    five_minute_packets_per_second: int
    v6_fail_close: int
    sctp_drop_override: int
    tcp_proxy: TcpProxy


InspectionName = Annotated[
    str, SchemaDoc("Inspect label including any subprotocol and policy map.")
]
ClassMap = Annotated[str, SchemaDoc("Class map name.")]
ServicePolicy = Annotated[str, SchemaDoc("Service policy name.")]


class ShowServicePolicyResult(TypedDict):
    """Global service policies by name, class map, and inspection."""

    global_policy: dict[ServicePolicy, dict[ClassMap, dict[InspectionName, Inspection]]]


_INSPECT = re.compile(
    rf"Inspect: ([^,]+?), packet ({NUMBER}), lock fail ({NUMBER}), drop ({NUMBER}), "
    rf"reset-drop ({NUMBER}), 5-min-pkt-rate ({NUMBER}) pkts/sec, "
    rf"v6-fail-close ({NUMBER}) sctp-drop-override ({NUMBER})"
)
_KEYS = (
    "packets",
    "lock_fail",
    "drop",
    "reset_drop",
    "five_minute_packets_per_second",
    "v6_fail_close",
    "sctp_drop_override",
)
_PROXY = re.compile(rf"tcp-proxy: bytes in buffer ({NUMBER}), bytes dropped ({NUMBER})")


def _inspections(rows: list[str]) -> dict[str, Inspection]:
    entries: dict[str, Inspection] = {}
    entry = None
    for line in rows:
        if m := _INSPECT.fullmatch(line):
            entry = cast(Inspection, counters(_KEYS, *m.groups()[1:]))
            add(entries, m[1].strip(), entry, line)
        elif entry is not None and (m := _PROXY.fullmatch(line)):
            proxy = counters(("bytes_in_buffer", "bytes_dropped"), *m.groups())
            add(cast(dict, entry), "tcp_proxy", proxy, line)
        else:
            raise ValueError(f"Invalid inspection: {line}")
    if not entries:
        raise ValueError("Missing inspections")
    return entries


@register(OS.CISCO_ASA, "show service-policy")
class ShowServicePolicyParser(
    BaseParser[ShowServicePolicyResult, "ShowServicePolicyResultWithNulls"]
):
    """Parser for Cisco ASA ``show service-policy``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServicePolicyResult:
        """Parse ``show service-policy`` CLI output."""
        rows = cli_lines(output)
        if not rows or rows[0] != "Global policy:":
            raise ValueError(f"Missing global policy: {rows[:1]}")
        result = ShowServicePolicyResult(global_policy={})
        for name, lines in named_blocks(
            rows[1:], re.compile(r"Service-policy: (\S+)")
        ).items():
            classes = named_blocks(lines, re.compile(r"Class-map: (\S+)"))
            result["global_policy"][name] = {
                key: _inspections(body) for key, body in classes.items()
            }
        return result
