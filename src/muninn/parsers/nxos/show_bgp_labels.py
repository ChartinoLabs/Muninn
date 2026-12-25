"""NX-OS BGP inbound and outbound labels."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import table_header, vrf_sections
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_labels import ShowBgpLabelsResultWithNulls


class LabelPath(TypedDict):
    """A BGP path with the reported label pair, including explicit nolabel."""

    status_codes: NotRequired[str]
    path_type: str
    next_hop: str
    in_label: NotRequired[int | str]
    out_label: NotRequired[int | str]
    vrf: NotRequired[str]


class RouteEntry(TypedDict):
    """Paths in CLI order for one network."""

    paths: list[LabelPath]


class AddressFamilyEntry(TypedDict):
    """Labels in one BGP table."""

    table_version: NotRequired[int]
    router_id: NotRequired[str]
    routes: dict[Prefix, RouteEntry]


class VrfEntry(TypedDict):
    """BGP tables in this VRF."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


class ShowBgpLabelsResult(TypedDict):
    """Label tables by VRF."""

    vrfs: dict[VrfName, VrfEntry]


_COLUMNS = re.compile(r"\s*Network\s+Next Hop\s+In label/Out label")
_PATH = re.compile(
    r"(.{2})(\S)([\da-fA-F:.]+/\d+)?\s+([\da-fA-F]*[.:][\da-fA-F:.]+)(?:\s+(.+))?"
)
_LABELS = re.compile(r"(N/A|[^/\s]+)/(N/A|[^/\s]*)(?:\s+\((\S+)\))?", re.I)


def _label(value: str) -> int | str:
    return int(value) if value.isdecimal() else value


def _paths(lines: list[str]) -> Iterator[str]:
    """Join indented continuations without consuming a following path."""
    row = ""
    for line in lines:
        if row and line.startswith("    "):
            row += " " + line.strip()
        else:
            if row:
                yield row
            row = line
    if row:
        yield row


def _path(match: re.Match[str]) -> LabelPath:
    path = LabelPath(
        path_type=match[2],
        next_hop=match[4],
    )
    if status := match[1].strip():
        path["status_codes"] = status
    if placeholder(match[5] or ""):
        return path
    if not (labels := _LABELS.fullmatch(match[5])):
        raise ValueError(f"Invalid labels: {match[0]}")
    if not placeholder(labels[1]):
        path["in_label"] = _label(labels[1])
    if not placeholder(labels[2]):
        path["out_label"] = _label(labels[2])
    if labels[3] and not placeholder(labels[3]):
        path["vrf"] = labels[3]
    return path


def _table(lines: list[str]) -> AddressFamilyEntry:
    version, router, index = table_header(lines, _COLUMNS)
    routes: dict[str, RouteEntry] = {}
    network = None
    for line in _paths(lines[index + 1 :]):
        match = _PATH.fullmatch(line)
        if not match or not (network := match[3] or network):
            raise ValueError(f"Invalid label path: {line}")
        routes.setdefault(network, {"paths": []})["paths"].append(_path(match))
    entry = AddressFamilyEntry(routes=routes)
    if version is not None:
        entry["table_version"] = version
    if router is not None:
        entry["router_id"] = router
    return entry


@register(
    OS.CISCO_NXOS,
    r"show bgp (?P<address_family>ipv[46] unicast) labels vrf (?P<vrf>[^\s|]+)",
    doc_template="show bgp <address-family> labels vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show bgp (?P<address_family>ipv[46] unicast) labels",
    doc_template="show bgp <address-family> labels",
)
class ShowBgpLabelsParser(
    BaseParser[ShowBgpLabelsResult, "ShowBgpLabelsResultWithNulls"]
):
    """Parse NX-OS BGP labels."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowBgpLabelsResult:
        """Read independent label tables for each family."""
        vrfs: dict[str, VrfEntry] = {}
        for name, family, lines in vrf_sections(output):
            vrf = vrfs.setdefault(name, {"address_families": {}})
            insert(vrf["address_families"], family, _table(lines), f"{name} {family}")
        return {"vrfs": vrfs}
