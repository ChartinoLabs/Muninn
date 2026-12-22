"""Parser for 'show standby brief' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_standby_brief import ShowStandbyBriefResultWithNulls

# Header line that marks the start of tabular data
_HEADER_RE = re.compile(
    r"^Interface\s+Grp\s+Pri\s+P\s+State\s+Active\s+Standby\s+Virtual\s+IP"
)

# Data line: interface, group, priority, preempt, state, active, standby, vip
_DATA_RE = re.compile(
    r"^(?P<interface>\S+)?\s+"
    r"(?P<group>\d+)\s+"
    r"(?P<priority>\d+)\s+"
    r"(?P<preempt>P)?\s*"
    r"(?P<state>\S+)\s+"
    r"(?P<active>\S+)\s+"
    r"(?P<standby>\S+)"
    r"(?:\s+(?P<virtual_ip>\S+))?"
)

# Continuation line: only contains a virtual IP (indented)
_CONTINUATION_RE = re.compile(r"^\s{10,}(?P<virtual_ip>\S+)\s*$")

_UNKNOWN_VALUE = "unknown"


GroupNumber = Annotated[str, SchemaDoc("HSRP group number.")]


class HsrpGroupEntry(TypedDict):
    """Schema for a single HSRP group entry."""

    priority: int
    preempt: bool
    state: str
    active: NotRequired[
        Annotated[str, SchemaDoc("Active router's IP address or `local`.")]
    ]
    standby: NotRequired[
        Annotated[str, SchemaDoc("Standby router's IP address or `local`.")]
    ]
    virtual_ip: NotRequired[str]


class HsrpInterfaceBriefEntry(TypedDict):
    """HSRP groups keyed by group number under one interface."""

    groups: dict[GroupNumber, HsrpGroupEntry]


class ShowStandbyBriefResult(TypedDict):
    """Schema for 'show standby brief' parsed output."""

    interfaces: dict[InterfaceName, HsrpInterfaceBriefEntry]


def _is_known(value: str | None) -> bool:
    """Check if a value is present and not 'unknown'."""
    return value is not None and value.lower() != _UNKNOWN_VALUE


def _preprocess_lines(lines: list[str]) -> list[str]:
    """Join interface names that wrap to the next line.

    When an interface name is too long, IOS wraps the remaining fields
    to the next line. This function detects that pattern and joins
    the two lines back together.
    """
    merged: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.rstrip()
        # An interface-only line: starts with non-space but doesn't match full data
        # e.g. "Vl4010\n     1    120 P Active..."
        if stripped and not stripped[0].isspace() and not _DATA_RE.match(stripped):
            if i + 1 < len(lines) and lines[i + 1].startswith(" "):
                merged.append(stripped + lines[i + 1])
                i += 2
                continue
        merged.append(line)
        i += 1
    return merged


def _parse_data_lines(lines: list[str]) -> dict[str, HsrpInterfaceBriefEntry]:
    """Parse data lines after the header into nested interface → group entries."""
    interfaces: dict[str, HsrpInterfaceBriefEntry] = {}
    last_iface_group: tuple[str, str] | None = None
    last_interface: str | None = None

    for line in lines:
        # Check for continuation line (virtual IP on its own line)
        cont_match = _CONTINUATION_RE.match(line)
        if cont_match and last_iface_group is not None:
            iface, grp = last_iface_group
            interfaces[iface]["groups"][grp]["virtual_ip"] = cont_match.group(
                "virtual_ip",
            )
            continue

        data_match = _DATA_RE.match(line)
        if not data_match:
            continue

        raw_interface = data_match.group("interface")
        if raw_interface:
            last_interface = canonical_interface_name(raw_interface, os=OS.CISCO_IOS)
        interface = last_interface or ""

        group_num = int(data_match.group("group"))
        group_str = str(group_num)
        last_iface_group = (interface, group_str)

        entry: HsrpGroupEntry = {
            "priority": int(data_match.group("priority")),
            "preempt": data_match.group("preempt") == "P",
            "state": data_match.group("state"),
        }

        active = data_match.group("active")
        if _is_known(active):
            entry["active"] = active

        standby = data_match.group("standby")
        if _is_known(standby):
            entry["standby"] = standby

        virtual_ip = data_match.group("virtual_ip")
        if _is_known(virtual_ip):
            entry["virtual_ip"] = virtual_ip

        iface_entry = interfaces.setdefault(
            interface,
            HsrpInterfaceBriefEntry(groups={}),
        )
        iface_entry["groups"][group_str] = entry

    return interfaces


@register(OS.CISCO_IOS, "show standby brief")
@register(OS.CISCO_IOSXE, "show standby brief")
class ShowStandbyBriefParser(
    BaseParser[ShowStandbyBriefResult, "ShowStandbyBriefResultWithNulls"]
):
    """Parser for 'show standby brief' on IOS/IOS-XE.

    Parses the HSRP group summary table showing interface, group number,
    priority, preempt state, HSRP state, and active/standby/virtual IPs.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowStandbyBriefResult:
        """Parse 'show standby brief' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            HSRP data nested as ``interfaces[ifname]["groups"][group_id]``.
        """
        lines = output.splitlines()

        # Find the header line to locate start of data
        data_start = 0
        for i, line in enumerate(lines):
            if _HEADER_RE.match(line):
                data_start = i + 1
                break

        data_lines = _preprocess_lines(lines[data_start:])
        interfaces = _parse_data_lines(data_lines)

        return {"interfaces": interfaces}
