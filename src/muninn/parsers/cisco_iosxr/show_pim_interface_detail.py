"""Parse IOS-XR `show pim interface detail`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

from ._multicast import XR_INTERFACE, blocks, interface, labels, present, unfold

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pim_interface_detail import ResultWithNulls


class Detail(TypedDict):
    """Interface and designated router details."""

    pim_status: NotRequired[str]
    neighbor_count: NotRequired[int]
    hello_interval: NotRequired[int]
    dr_priority: NotRequired[int]
    primary_address: NotRequired[str]
    flags: NotRequired[list[str]]
    bfd_state: NotRequired[str]
    bfd_interval_ms: NotRequired[int]
    bfd_multiplier: NotRequired[int]
    dr: NotRequired[str]
    propagation_delay: NotRequired[int]
    configured_propagation_delay: NotRequired[int]
    override_interval: NotRequired[int]
    configured_override_interval: NotRequired[int]
    hello_timer: NotRequired[str]
    neighbor_filter: NotRequired[str]


class Result(TypedDict):
    """PIM interfaces by VRF."""

    vrfs: dict[VrfName, dict[InterfaceName, Detail]]


def _bfd(entry: Detail, value: str) -> None:
    state, sep, timers = value.partition("/")
    entry["bfd_state"] = state
    if sep:
        interval, multiplier = timers.split("/")
        if present(interval):
            entry["bfd_interval_ms"] = int(interval.removesuffix(" ms"))
        if present(multiplier):
            entry["bfd_multiplier"] = int(multiplier)


def _settings(entry: Detail, fields: dict[str, str]) -> None:
    if "BFD" in fields:
        _bfd(entry, fields["BFD"])
    if "Propagation delay" in fields:
        value, sep, configured = fields["Propagation delay"].partition("(config:")
        entry["propagation_delay"] = int(value)
        if sep:
            entry["configured_propagation_delay"] = int(configured.rstrip(")"))
    if "Override Interval" in fields:
        value, sep, configured = fields["Override Interval"].partition("(config:")
        entry["override_interval"] = int(value)
        if sep:
            entry["configured_override_interval"] = int(configured.rstrip(")"))


def _addresses(entry: Detail, fields: dict[str, str]) -> None:
    if "Primary Address" in fields:
        entry["primary_address"] = fields["Primary Address"]
    if "Flags" in fields:
        entry["flags"] = fields["Flags"].split()
    if "DR" in fields:
        entry["dr"] = fields["DR"]
    if "Hello Timer" in fields:
        entry["hello_timer"] = fields["Hello Timer"]
    if "Neighbor Filter" in fields:
        entry["neighbor_filter"] = fields["Neighbor Filter"]


def _detail(match: re.Match[str], lines: list[str]) -> Detail:
    entry: Detail = {}
    if present(match[2]):
        entry["pim_status"] = match[2]
    if present(match[3]):
        entry["neighbor_count"] = int(match[3])
    if present(match[4]):
        entry["hello_interval"] = int(match[4])
    if present(match[5]):
        entry["dr_priority"] = int(match[5])
    fields = labels(lines)
    _settings(entry, fields)
    _addresses(entry, fields)
    if not entry:
        raise ValueError("Empty PIM interface")
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show pim(?: vrf (?P<vrf_name>\S+))?(?: (?P<af>ipv4|ipv6))? interface detail",
    doc_template="show pim [vrf <vrf-name>] [<af>] interface detail",
)
class ShowPimInterfaceDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show pim interface detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract pim interface detail data."""
        vrfs: dict[str, dict[str, Detail]] = {}
        prefix = rf"{XR_INTERFACE}(?:\s|$)"
        row = rf"({XR_INTERFACE})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"
        rows = unfold(output, r"^Flags\s*:", r"[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*")
        for header, lines in blocks(
            rows, r"PIM interfaces in VRF (.+)", "PIM interfaces in VRF"
        ):
            entries = vrfs.setdefault(header[1], {})
            for match, details in blocks(lines, row, prefix, allow_empty=True):
                name = interface(match[1])
                if name in entries:
                    raise ValueError("Repeated PIM interface")
                entries[name] = _detail(match, details)
        return {"vrfs": vrfs}
