"""Parse IOS-XE 'show ipv6 rip' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_routing import (
    Redistribution,
    interfaces,
    redistribution,
    sections,
    settings,
)
from muninn.parsers.iosxe._routing import NUMBER, add, blocks, lines, present
from muninn.parsers.iosxe.show_ip_protocols import RoutingProtocol
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_rip import ShowIpv6RipResultWithNulls


ProcessName = Annotated[str, SchemaDoc("IPv6 RIP process name.")]


class RipProcess(TypedDict):
    """RIP settings, counters, interfaces and redistribution in one process or VRF."""

    port: NotRequired[int]
    multicast_group: NotRequired[str]
    pid: NotRequired[int]
    administrative_distance: NotRequired[int]
    maximum_paths: NotRequired[int]
    updates_every_seconds: NotRequired[int]
    expire_after_seconds: NotRequired[int]
    holddown_seconds: NotRequired[int]
    garbage_collect_after_seconds: NotRequired[int]
    split_horizon: NotRequired[str]
    poison_reverse: NotRequired[str]
    default_routes: NotRequired[str]
    periodic_updates: NotRequired[int]
    trigger_updates: NotRequired[int]
    full_advertisement: NotRequired[int]
    delayed_events: NotRequired[int]
    interfaces: NotRequired[list[str]]
    redistribution: NotRequired[dict[RoutingProtocol, Redistribution]]


class ShowIpv6RipResult(TypedDict):
    """IPv6 RIP status by process name or VRF, depending on the printed heading."""

    processes: NotRequired[dict[ProcessName, RipProcess]]
    vrfs: NotRequired[dict[VrfName, RipProcess]]


_HEADER = re.compile(
    rf'RIP (process|VRF) "([^"]+)", port ({NUMBER}), '
    rf"multicast-group (\S+), pid ({NUMBER})"
)
_FIELDS = (
    re.compile(
        rf"Administrative distance is (?P<administrative_distance>{NUMBER})\."
        rf" Maximum paths is (?P<maximum_paths>{NUMBER})"
    ),
    re.compile(
        rf"Updates every (?P<updates_every_seconds>{NUMBER}) seconds,"
        rf" expire after (?P<expire_after_seconds>{NUMBER})"
    ),
    re.compile(
        rf"Holddown lasts (?P<holddown_seconds>{NUMBER}) seconds,"
        rf" garbage collect after (?P<garbage_collect_after_seconds>{NUMBER})"
    ),
    re.compile(
        r"Split horizon is (?P<split_horizon>.+);"
        r" poison reverse is (?P<poison_reverse>.+)"
    ),
    re.compile(r"Default routes are (?P<default_routes>.+)"),
    re.compile(
        rf"Periodic updates (?P<periodic_updates>{NUMBER}),"
        rf" trigger updates (?P<trigger_updates>{NUMBER})"
    ),
    re.compile(
        rf"Full Advertisement (?P<full_advertisement>{NUMBER}),"
        rf" Delayed Events (?P<delayed_events>{NUMBER})"
    ),
)


def _fields(line: str, rows: list[str]) -> dict[str, object]:
    if line == "Redistribution:":
        return {"redistribution": redistribution(rows)}
    if line == "Interfaces:":
        names, passive = interfaces(rows)
        if passive:
            raise ValueError(f"Unexpected passive interface: {rows}")
        return {"interfaces": names}
    return settings(
        line, _FIELDS, text=("split_horizon", "poison_reverse", "default_routes")
    )


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 rip vrf (?P<vrf>[^\s|]+)",
    doc_template="show ipv6 rip vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ipv6 rip")
class ShowIpv6RipParser(BaseParser[ShowIpv6RipResult, "ShowIpv6RipResultWithNulls"]):
    """Parse 'show ipv6 rip' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RipResult:
        """Collect each process or VRF independently."""
        result = ShowIpv6RipResult()
        for header, body in blocks(lines(output), _HEADER):
            kind, name, port, group, pid = header.groups()
            fields: dict[str, object] = {}
            if present(port):
                fields["port"] = int(port)
            if present(group):
                fields["multicast_group"] = group
            if present(pid):
                fields["pid"] = int(pid)
            for row, values in sections(body):
                for key, value in _fields(row, values).items():
                    add(fields, key, value, row)
            if kind == "VRF":
                entries = result.setdefault("vrfs", {})
            else:
                entries = result.setdefault("processes", {})
            add(entries, name, cast(RipProcess, fields), header[0])
        return result
