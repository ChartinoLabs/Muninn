"""Parse IOS-XR show cef [vrf <vrf>] [<afi>] <prefix> detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._routing_fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cef_prefix_detail import ResultWithNulls

LevelPathIndex = Annotated[str, SchemaDoc("Path index in brackets within the level.")]
LevelNumber = Annotated[str, SchemaDoc("Recursive forwarding level number.")]
PathIndex = Annotated[str, SchemaDoc("Forwarding path index from the path-idx field.")]
HashBucket = Annotated[str, SchemaDoc("Load distribution hash bucket number.")]
WeightSlot = Annotated[str, SchemaDoc("Slot number from the weight table.")]


class Resolution(TypedDict, total=False):
    """Resolution and imposed labels by outgoing interface."""

    resolved_via: str
    interfaces: dict[InterfaceName, list[str]]


class Path(TypedDict):
    """Forwarding path indexed by path-idx."""

    via: str
    dependencies: int
    flags: str
    interface: NotRequired[str]
    path_type: NotRequired[str]
    weight: NotRequired[int]
    traffic_class: NotRequired[int]
    nhid: str
    pointers: list[str]
    unresolved: NotRequired[bool]
    next_hop_vrf: NotRequired[str]
    next_hop_table: NotRequired[str]
    next_hops: NotRequired[dict[Prefix, Resolution]]
    srv6_behavior: NotRequired[str]
    sid_list: NotRequired[list[str]]
    remote_adjacency: NotRequired[bool]
    local_label: NotRequired[int | str]
    labels_imposed: NotRequired[list[str]]


class Hash(TypedDict):
    """Load distribution bucket."""

    ok: str
    interface: str
    address: str


class Weight(TypedDict):
    """Weight of one forwarding slot."""

    weight: int
    normalized_weight: int
    traffic_class: int


class LevelPath(TypedDict):
    """Forwarding choice at one level."""

    via: str
    path_type: str


class Level(TypedDict):
    """Recursive forwarding level."""

    load_distribution: str
    paths: NotRequired[dict[LevelPathIndex, LevelPath]]


class Result(TypedDict):
    """CEF prefix, gateway array and load distribution."""

    prefix: str
    version: int
    action: NotRequired[str]
    internal: str
    updated: NotRequired[str]
    remote_adjacency: NotRequired[str]
    prefix_length: NotRequired[int]
    traffic_index: NotRequired[int]
    precedence: NotRequired[str]
    priority: NotRequired[int]
    gateway_array: NotRequired[str]
    reference_count: NotRequired[int]
    flags: NotRequired[str]
    source: NotRequired[str]
    source_id: NotRequired[int]
    backups: NotRequired[int]
    gateway_info: NotRequired[str]
    ldi_type: NotRequired[int]
    ldi_reference_count: NotRequired[int]
    ldi_pointer: NotRequired[str]
    shared_ldi: NotRequired[str]
    gateway_update_type: NotRequired[int]
    gateway_update_time: NotRequired[str]
    ldi_update_time: NotRequired[str]
    ldi_timestamp: NotRequired[str]
    levels: NotRequired[dict[LevelNumber, Level]]
    paths: NotRequired[dict[PathIndex, Path]]
    load_distribution: NotRequired[str]
    load_reference_count: NotRequired[int]
    hashes: NotRequired[dict[HashBucket, Hash]]
    weights: NotRequired[dict[WeightSlot, Weight]]


_FIELDS = {
    "Updated ": r"(?P<updated>.+)",
    "Prefix Len ": (
        r"(?P<prefix_length>\d+), traffic index "
        r"(?P<traffic_index>\d+), precedence (?P<precedence>\S+), priority "
        r"(?P<priority>\d+)"
    ),
    "gateway array (": (
        r"(?P<gateway_array>[^)]+)\) reference count "
        r"(?P<reference_count>\d+), flags (?P<flags>\S+), source "
        r"(?P<source>\S+) \((?P<source_id>\d+)\), (?P<backups>\d+) "
        r"backups"
    ),
    "LW-LDI[": (
        r"type=(?P<ldi_type>\d+), refc=(?P<ldi_reference_count>\d+), "
        r"ptr=(?P<ldi_pointer>\S+), sh-ldi=(?P<shared_ldi>\S+)\]"
    ),
    "gateway array update type-time ": (
        r"(?P<gateway_update_type>\d+) (?P<gateway_update_time>.+)"
    ),
    "LDI Update time ": r"(?P<ldi_update_time>.+)",
    "LW-LDI-TS ": r"(?P<ldi_timestamp>.+)",
    "Load distribution:": (
        r"(?P<load_distribution>.+) \(refcount "
        r"(?P<load_reference_count>\d+)\)"
    ),
}
_NUMERIC = {
    "prefix_length",
    "traffic_index",
    "priority",
    "reference_count",
    "source_id",
    "backups",
    "ldi_type",
    "ldi_reference_count",
    "gateway_update_type",
    "load_reference_count",
}


def _path(header: str, line: str) -> tuple[str, Path] | None:
    via = re.fullmatch(
        r"via (\S+), (?:(\S+), )?(\d+) dependencies, (.+) \[flags ([^\]]+)\]", header
    )
    index = re.fullmatch(r"path-idx (\d+)\s+(?:\S+\s+)*?NHID (\S+) \[([^]]+)\]", line)
    if not via or not index:
        return None
    path = Path(
        via=via[1],
        dependencies=int(via[3]),
        flags=via[5],
        nhid=index[2],
        pointers=index[3].split(),
    )
    if via[2]:
        path["interface"] = canonical_interface_name(via[2], os=OS.CISCO_IOSXR)
    if m := re.fullmatch(r"weight (\d+), class (\d+)(?:, (.+))?", via[4]):
        path.update(weight=int(m[1]), traffic_class=int(m[2]))
        if m[3]:
            path["path_type"] = m[3]
    elif not via[4].startswith("weight "):
        path["path_type"] = via[4]
    else:
        return None
    return index[1], path


def _detail(path: Path, line: str) -> None:
    if line == "unresolved":
        path["unresolved"] = True
    elif line == "remote adjacency":
        path["remote_adjacency"] = True
    elif m := re.fullmatch(r"next hop VRF - '(.+)', table - (\S+)", line):
        path.update(next_hop_vrf=m[1], next_hop_table=m[2])
    elif m := re.fullmatch(r"next hop (\S+)(?: via (\S+))?", line):
        resolution = path.setdefault("next_hops", {}).setdefault(m[1], {})
        if m[2]:
            resolution["resolved_via"] = m[2]
    elif m := re.fullmatch(r"SRv6 (.+) SID-list \{(.+)\}", line):
        path["srv6_behavior"] = m[1]
        path.setdefault("sid_list", []).extend(m[2].split())
    elif (
        line.startswith("local label ")
        or line.startswith("next hop ")
        and "labels imposed" in line
    ):
        _labels(path, line)


def _labels(path: Path, line: str) -> None:
    value, _, labels = line.partition("labels imposed ")
    imposed = [
        label
        for label in labels.strip("{}").split()
        if label.lower() not in {"none", "n/a", "-"}
    ]
    if value.startswith("local label "):
        label = value.removeprefix("local label ").strip()
        if label.lower() not in {"none", "n/a", "-", ""}:
            path["local_label"] = int(label) if label.isdecimal() else label
        if imposed:
            path.setdefault("labels_imposed", []).extend(imposed)
    else:
        _, _, hop, iface = value.split()
        resolution = path.setdefault("next_hops", {}).setdefault(hop, {})
        name = canonical_interface_name(iface, os=OS.CISCO_IOSXR)
        resolution.setdefault("interfaces", {}).setdefault(name, []).extend(imposed)


def _list_end(line: str) -> str:
    """Identify a wrapped list by its opening line."""
    if re.fullmatch(r"Load distribution:\s*[\d ]+", line):
        return ")"
    if ("SID-list {" in line or "labels imposed {" in line) and "}" not in line:
        return "}"
    if line.startswith("via ") and "[flags " in line and "]" not in line:
        return "]"
    return ""


def _lines(output: str) -> list[str]:
    """Join lists before numeric continuations can be mistaken for hash rows."""
    lines: list[str] = []
    closing = ""
    for raw in output.splitlines():
        line = raw.strip()
        if closing == "]" and line.startswith(("via ", "path-idx ")):
            closing = ""
        if closing:
            pattern = (
                r"[\d ]*(?:\(refcount \d+\))?"
                if closing == ")"
                else r"[\w.:, /-]*[}\]]?"
            )
            if line and re.fullmatch(pattern, line):
                lines[-1] += " " + line
                if line.endswith(closing):
                    closing = ""
                continue
            if closing == "}":
                continue
        lines.append(line)
        closing = _list_end(line)
    if closing == "}":
        raise ValueError("Incomplete CEF list")
    return lines


def _weight(result: Result, line: str) -> None:
    m = re.fullmatch(
        r"slot (\d+), weight (\d+), normalized_weight (\d+), class (\d+)", line
    )
    if not m or m[1] in result.get("weights", {}):
        raise ValueError(line)
    result.setdefault("weights", {})[m[1]] = Weight(
        weight=int(m[2]), normalized_weight=int(m[3]), traffic_class=int(m[4])
    )


def _hash_row(result: Result, line: str) -> None:
    parts = line.split()
    if len(parts) != 4 or not parts[0].isdecimal():
        raise ValueError(line)
    bucket, ok, interface, address = parts
    hashes = result.setdefault("hashes", {})
    if bucket in hashes:
        raise ValueError(line)
    hashes[bucket] = Hash(
        ok=ok,
        interface=canonical_interface_name(interface, os=OS.CISCO_IOSXR),
        address=address,
    )


def _metadata(result: Result, lines: list[str]) -> None:
    level = None
    for line in lines:
        if line.startswith("slot "):
            _weight(result, line)
        elif line.startswith("remote adjacency to "):
            result["remote_adjacency"] = canonical_interface_name(
                line.split()[-1], os=OS.CISCO_IOSXR
            )
        elif re.match(r"\[\d+ type ", line):
            result["gateway_info"] = line[1:-1]
        elif m := re.fullmatch(r"Level (\d+) - Load distribution: (.+)", line):
            level = Level(load_distribution=m[2])
            result.setdefault("levels", {})[m[1]] = level
        elif level is not None and (
            m := re.fullmatch(r"\[(\d+)\] via (\S+), (.+)", line)
        ):
            paths = level.setdefault("paths", {})
            if m[1] in paths:
                raise ValueError(line)
            paths[m[1]] = LevelPath(via=m[2], path_type=m[3])
        elif line.split() == ["Hash", "OK", "Interface", "Address"]:
            result.setdefault("hashes", {})
        elif "hashes" in result and line and not re.fullmatch(r"\S+#", line):
            _hash_row(result, line)
        else:
            read_fields(result, line, _FIELDS, _NUMERIC)


def _paths(result: Result, lines: list[str]) -> None:
    saw_via = False
    header = ""
    path = None
    for line in lines:
        if line.startswith("via "):
            saw_via = True
            header = line
            path = None
        elif line.startswith("path-idx "):
            parsed = _path(header, line)
            header = ""
            if parsed is None:
                path = None
                continue
            index, path = parsed
            paths = result.setdefault("paths", {})
            if index in paths:
                raise ValueError(line)
            paths[index] = path
        elif path is not None:
            _detail(path, line)
    if saw_via and "paths" not in result:
        raise ValueError("No usable CEF paths")


@register(
    OS.CISCO_IOSXR,
    (
        r"show cef(?: vrf (?P<vrf>\S+))?(?: (?P<afi>ipv[46]))? "
        r"(?P<prefix>[\da-f.:]+(?:/\d+)?) detail"
    ),
    doc_template="show cef [vrf <vrf>] [<afi>] <prefix> detail",
)
class ShowCefPrefixDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show cef [vrf <vrf>] [<afi>] <prefix> detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = _lines(output)
        for i, line in enumerate(lines):
            if m := re.fullmatch(
                r"([\da-fA-F.:]+/\d+), version (\d+), (?:(.+), )?internal (.+)", line
            ):
                result = Result(prefix=m[1], version=int(m[2]), internal=m[4])
                if m[3]:
                    result["action"] = m[3]
                _metadata(result, lines[i + 1 :])
                _paths(result, lines[i + 1 :])
                return result
        raise ValueError("Missing CEF prefix")
