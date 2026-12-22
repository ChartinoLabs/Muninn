"""Parse IOS-XR show static [vrf <vrf>] [<afi>] topology detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_static_topology_detail import ResultWithNulls

NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]
Family = Annotated[str, SchemaDoc("Address family, either `IPv4` or `IPv6`.")]
Subfamily = Annotated[
    str, SchemaDoc("Subsequent address family, such as `Unicast` or `Multicast`.")
]


class Path(TypedDict):
    """Static path metrics and state."""

    metrics: list[int]
    object: NotRequired[str]
    explicit_path: NotRequired[str]
    local_label: NotRequired[str]
    installed_at: NotRequired[str]
    configured_at: NotRequired[str]
    version: NotRequired[int]
    status: NotRequired[str]
    best_tag: NotRequired[int]
    both_next_hop_and_interface: NotRequired[bool]


class Route(TypedDict, total=False):
    """Paths specified by interface, next hop or both."""

    interfaces: dict[InterfaceName, Path]
    next_hops: dict[NextHopAddress, Path]
    interface_next_hops: dict[InterfaceName, dict[NextHopAddress, Path]]


class Table(TypedDict):
    """Static routes for one VRF."""

    table_id: str
    last_path_event: NotRequired[str]
    prefixes: NotRequired[dict[Prefix, Route]]


class Result(TypedDict):
    """Static topology by VRF, AFI and SAFI."""

    vrfs: dict[VrfName, dict[Family, dict[Subfamily, Table]]]


_MISSING = {"none", "n/a", "-"}


def _attributes(
    path: Path, line: str, obj: str, explicit: str, label: list[str], *, has_label: bool
) -> None:
    if bool(label) != has_label:
        raise ValueError(line)
    if label and label != ["No", "label"]:
        if len(label) != 1:
            raise ValueError(line)
        if label[0].lower() not in _MISSING:
            path["local_label"] = label[0]
    if explicit.lower() not in _MISSING:
        path["explicit_path"] = explicit
    if obj.lower() not in _MISSING:
        path["object"] = obj


def _path(route: Route, line: str, *, has_label: bool) -> Path:
    iface, hop, obj, explicit, metrics, *label = line.split()
    if not re.fullmatch(r"\[\d+(?:/\d+){4}\]", metrics):
        raise ValueError(line)
    path = Path(metrics=[int(n) for n in metrics[1:-1].split("/")])
    _attributes(path, line, obj, explicit, label, has_label=has_label)
    if iface.lower() in _MISSING:
        if hop.lower() in _MISSING:
            raise ValueError(line)
        paths = route.setdefault("next_hops", {})
        key = hop
    else:
        name = canonical_interface_name(iface.replace("_", "/"), os=OS.CISCO_IOSXR)
        if hop.lower() in _MISSING:
            paths = route.setdefault("interfaces", {})
            key = name
        else:
            paths = route.setdefault("interface_next_hops", {}).setdefault(name, {})
            key = hop
    if key in paths:
        raise ValueError(line)
    paths[key] = path
    return path


def _detail(path: Path, line: str) -> None:
    if line.startswith("Path is installed into RIB at "):
        path["installed_at"] = line.removeprefix("Path is installed into RIB at ")
    elif line.startswith("Path is configured at "):
        path["configured_at"] = line.removeprefix("Path is configured at ")
    elif line.startswith("Path version: "):
        version, status = line[14:].split(", Path status: ")
        path.update(version=int(version), status=status)
    elif line.startswith("Path has best tag: "):
        path["best_tag"] = int(line.split()[-1])
    elif line == "Path contains both next-hop and outbound interface.":
        path["both_next_hop_and_interface"] = True


def _table(table: Table, lines: list[str]) -> None:
    has_label = any(
        line.startswith("Prefix/Len") and "Local-Label" in line for line in lines
    )
    if any(line.startswith("Prefix/Len") for line in lines):
        table["prefixes"] = {}
    route = None
    path = None
    for line in lines:
        if line.startswith("Last path event occured at "):
            table["last_path_event"] = line.removeprefix("Last path event occured at ")
            continue
        if re.match(r"[\da-fA-F.:]+/\d+(?:\s|$)", line):
            prefix, *fields = line.split(maxsplit=1)
            route = table.setdefault("prefixes", {}).setdefault(prefix, {})
            path = None
            if not fields:
                continue
            line = fields[0]
        elif not (
            line
            and (
                line.startswith("None ")
                or INTERFACE_NAME_RE.fullmatch(line.split()[0].replace("_", "/"))
                or re.match(r"(?:\S+\s+){4}\[", line)
            )
        ):
            if path is not None:
                _detail(path, line)
            continue
        if route is None:
            raise ValueError(line)
        row, sep, rest = line.partition("Path is ")
        path = _path(route, row.rstrip(), has_label=has_label)
        if sep:
            _detail(path, sep + rest)


@register(
    OS.CISCO_IOSXR,
    r"show static(?: vrf (?P<vrf>\S+))?(?: (?P<afi>ipv[46]))? topology detail",
    doc_template="show static [vrf <vrf>] [<afi>] topology detail",
)
class ShowStaticTopologyDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show static [vrf <vrf>] [<afi>] topology detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(vrfs={})
        for block in re.split(r"(?m)^[ \t]*VRF: ", output)[1:]:
            header, *lines = map(str.strip, block.splitlines())
            m = re.fullmatch(r"(.+) Table Id: (\S+) AFI: (\S+) SAFI: (\S+)", header)
            if not m:
                raise ValueError(header)
            tables = result["vrfs"].setdefault(m[1], {}).setdefault(m[3], {})
            if m[4] in tables:
                raise ValueError(header)
            table = Table(table_id=m[2])
            _table(table, lines)
            if not all(table.get("prefixes", {}).values()):
                raise ValueError("Incomplete static route")
            tables[m[4]] = table
        if not result["vrfs"]:
            raise ValueError("Missing static topology")
        return result
