"""Parse IOS-XE FED multicast interface state."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import Asic, Mvrf, asic_sections
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    labeled_fields,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_multicast_interface import (
        ShowPlatformSoftwareFedMulticastInterfaceResultWithNulls,
    )


class Pim(TypedDict, total=False):
    """Interface and hardware PIM states."""

    pim_state: str
    hw_pim_state: dict[Asic, str]


class ShowPlatformSoftwareFedMulticastInterfaceResult(TypedDict):
    """PIM state by VRF ID."""

    vrfs: dict[Mvrf, Pim]


def _hardware(rows: list[str]) -> str | None:
    fields = labeled_fields(rows, {"Hw Pim State": "hw_pim_state"})
    return cast(str | None, fields.get("hw_pim_state"))


def _interface(rows: list[str]) -> tuple[str, Pim]:
    rows, sections = asic_sections(rows, "Hw Info Asic", _hardware)
    fields = labeled_fields(rows, {"Pim State": "pim_state", "Vrf ID": "vrf_id"})
    vrf = fields.pop("vrf_id", None)
    if not isinstance(vrf, str):
        raise ValueError(f"Missing VRF ID: {rows}")
    hardware = {index: state for index, state in sections.items() if state is not None}
    if hardware:
        fields["hw_pim_state"] = hardware
    return vrf, cast(Pim, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<ip_type>ip|ipv6) multicast interface (?P<if_id>[^\s|]+)",
    doc_template=(
        "show platform software fed switch <switch> <ip-type> multicast "
        "interface <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) "
    r"(?P<ip_type>ip|ipv6) multicast interface (?P<if_id>[^\s|]+)",
    doc_template=(
        "show platform software fed <mode> <ip-type> multicast interface <if-id>"
    ),
)
class ShowPlatformSoftwareFedMulticastInterfaceParser(
    BaseParser[
        ShowPlatformSoftwareFedMulticastInterfaceResult,
        "ShowPlatformSoftwareFedMulticastInterfaceResultWithNulls",
    ]
):
    """Read FED multicast interface state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMulticastInterfaceResult:
        """Parse multicast interface state."""
        vrfs: dict[str, Pim] = {}
        rows = cli_lines(output)
        # Each VRF ID follows the optional software state and precedes its ASICs.
        starts = [
            i - 1 if i and re.match(r"Pim State\s*:", rows[i - 1]) else i
            for i, row in enumerate(rows)
            if re.match(r"Vrf ID\s*:", row)
        ]
        if not starts or starts[0]:
            raise ValueError(f"Expected multicast interface: {rows}")
        for start, end in zip(starts, [*starts[1:], len(rows)], strict=True):
            vrf, state = _interface(rows[start:end])
            add(vrfs, vrf, state, str(rows[start : start + 2]))
        return {"vrfs": vrfs}
