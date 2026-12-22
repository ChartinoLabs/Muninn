"""Parse IOS-XE show ip pim rp mapping."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX_RE
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_rp_mapping import (
        ShowIpPimRpMappingResultWithNulls,
    )

SelectionMethod = Annotated[
    str, SchemaDoc("Rendezvous point selection method, such as `Auto-RP` or `Static`.")
]
RpAddress = Annotated[str, SchemaDoc("Rendezvous point's IP address.")]
AccessList = Annotated[str, SchemaDoc("Access list name or number.")]


class Mapping(TypedDict, total=False):
    """Attributes of a static or learned RP."""

    mode: str
    version: str
    info_source: str
    elected: bool
    priority: int
    holdtime: int
    uptime: str
    expires: str


Methods = dict[SelectionMethod, dict[RpAddress, Mapping]]


class ShowIpPimRpMappingResult(TypedDict):
    """Mappings by range or ACL, selection method and RP."""

    groups: NotRequired[dict[Prefix, Methods]]
    acls: NotRequired[dict[AccessList, Methods]]


def _source(line: str, entry: Mapping) -> str:
    match = re.fullmatch(
        rf"Info source: ({IPV4_ADDRESS}) \([^)]+\), (elected )?via ([^,]+)"
        r"(?:, priority (\d+), holdtime (\d+))?",
        line,
    )
    if not match:
        raise ValueError(f"Invalid RP information source: {line}")
    address, elected, method, priority, holdtime = match.groups()
    entry["info_source"] = address
    if elected:
        entry["elected"] = True
    if priority:
        entry.update(priority=int(priority), holdtime=int(holdtime))
    return method


def _header(
    result: ShowIpPimRpMappingResult, line: str
) -> tuple[Methods, str | None, str | None]:
    match = re.fullmatch(
        r"(Group\(s\):?|Acl:) ([^,\s]+)(?:, ([^,]+)(?:, ([^,]+))?)?",
        line,
    )
    if not match:
        raise ValueError(f"Invalid mapping header: {line}")
    label, key, method, mode = match.groups()
    if label != "Acl:" and not IPV4_PREFIX_RE.fullmatch(key):
        raise ValueError(f"Invalid group range: {key}")
    table = (
        result.setdefault("acls", {})
        if label == "Acl:"
        else result.setdefault("groups", {})
    )
    return table.setdefault(key, {}), method, mode


def _rp(
    line: str, methods: Methods | None, static: str | None, mode: str | None
) -> tuple[str, Mapping]:
    if methods is None:
        raise ValueError("RP without mapping header")
    match = re.fullmatch(rf"RP:? ({IPV4_ADDRESS}) \([^)]+\)(?:, ([^,\s]+))?", line)
    if not match:
        raise ValueError(f"Invalid RP: {line}")
    entry = Mapping()
    if mode and not missing(mode):
        entry["mode"] = mode
    if match[2] and not missing(match[2]):
        entry["version"] = match[2]
    if static:
        methods.setdefault(static, {})[match[1]] = entry
    return match[1], entry


def _timers(line: str, entry: Mapping | None) -> None:
    match = re.fullmatch(r"Uptime: ([^,]+), expires: ([^,]+)", line)
    if not match or entry is None:
        raise ValueError(f"Invalid RP timers: {line}")
    if not missing(match[1]):
        entry["uptime"] = match[1]
    if not missing(match[2]):
        entry["expires"] = match[2]


def _validate(
    methods: Methods | None, static: str | None, entry: Mapping | None
) -> None:
    if methods is None:
        return
    if entry is None:
        raise ValueError("Missing RP for mapping")
    if not static and "info_source" not in entry:
        raise ValueError("Missing RP information source")


@register(OS.CISCO_IOSXE, "show ip pim rp mapping")
@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) rp mapping")
class ShowIpPimRpMappingParser(
    BaseParser[ShowIpPimRpMappingResult, "ShowIpPimRpMappingResultWithNulls"]
):
    """Parse show ip pim rp mapping."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimRpMappingResult:
        """Extract show ip pim rp mapping data."""
        result = ShowIpPimRpMappingResult()
        methods = None
        static = mode = entry = None
        address = ""
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith(("Group(s)", "Acl:")):
                _validate(methods, static, entry)
                methods, static, mode = _header(result, line)
                entry = None
            elif re.match(r"RP:? (?:\d+\.|\S+ \([^)]+\))", line):
                if entry is not None:
                    _validate(methods, static, entry)
                address, entry = _rp(line, methods, static, mode)
            elif line.startswith("Info source:"):
                if methods is None or entry is None or static or "info_source" in entry:
                    raise ValueError("Unexpected RP information source")
                method = _source(line, entry)
                methods.setdefault(method, {})[address] = entry
            elif line.startswith("Uptime:"):
                _timers(line, entry)
        _validate(methods, static, entry)
        if methods is None:
            raise ValueError("No RP mappings found")
        return result
