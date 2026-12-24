"""Parse IOS-XR show rip [vrf <vrf>] statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rip_statistics import ResultWithNulls


class Result(TypedDict, total=False):
    """RIP packet and allocation counters."""

    total_messages_sent: int
    message_send_failures: int
    regular_updates_sent: int
    queries_answered: int
    rib_updates: int
    total_packets_received: int
    discarded_packets: int
    discarded_routes: int
    packet_received_at_standby: int
    number_of_routes_allocated: int
    number_of_paths_allocated: int
    route_malloc_failures: int
    path_malloc_failures: int


def _counter_key(label: str) -> str:
    return (
        label.lower()
        .replace(" ", "_")
        .replace("queries_responsed_to", "queries_answered")
    )


@register(
    OS.CISCO_IOSXR,
    r"show rip(?: vrf (?P<vrf>\S+))? statistics",
    doc_template="show rip [vrf <vrf>] statistics",
)
class ShowRipStatisticsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip [vrf <vrf>] statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        counters: dict[str, int] = {}
        for line in map(str.strip, output.splitlines()):
            label, _, value = line.partition(":")
            key = _counter_key(label)
            if key in Result.__annotations__ and value.strip().lower() not in {
                "",
                "none",
                "n/a",
                "-",
            }:
                counters[key] = int(value)
        if not counters:
            raise ValueError("Missing RIP statistics")
        return cast(Result, counters)


@register(
    OS.CISCO_IOSXR,
    r"show rip ipv6(?: vrf (?P<vrf>\S+))? statistics",
    doc_template="show rip ipv6 [vrf <vrf>] statistics",
)
class ShowRipIpv6StatisticsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip ipv6 [vrf <vrf>] statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read RIPng output."""
        lines = Lines(output)
        lines.require("RIPv6 statistics:")
        counters: dict[str, int] = {}
        while lines.line:
            row = lines.require(r"([^:]+):\s+(.+)")
            if placeholder(row[2]):
                continue
            key = _counter_key(row[1])
            if key not in Result.__annotations__ or not row[2].isdigit():
                raise ValueError(row[0])
            check_new(counters, key, row[0])
            counters[key] = int(row[2])
        if not counters:
            raise ValueError("Missing RIP statistics")
        return cast(Result, counters)
