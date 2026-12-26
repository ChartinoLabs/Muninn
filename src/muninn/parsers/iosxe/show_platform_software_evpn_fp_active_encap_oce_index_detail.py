"""Parse IOS-XE EVPN encapsulation OCE details."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import interface
from muninn.parsers.iosxe._fields import cli_lines, counter_value, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_evpn_fp_active_encap_oce_index_detail import (  # noqa: E501
        ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailResultWithNulls,
    )


class Oce(TypedDict, total=False):
    """One object in the forwarding chain, including any adjacency details."""

    oce_type: str
    number_of_children: int
    flags: str
    atom_flags: str
    next_hop: str
    efi_name: str
    next_hw_oce_ptr: str
    encap_str: str
    adj_type: str
    encap_len: int
    l3_mtu: int
    adj_flags: str
    fixup_flags: str
    fixup_flag_names: list[str]
    output_uidb: int
    interface_name: str
    encap: str
    next_hop_address: str
    lisp_fixup_hw_ptr: str
    fixup_flags_2: str
    fixup_flag_names_2: list[str]


class ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailResult(TypedDict):
    """OCEs in forwarding order. No individual OCE index is printed."""

    oces: list[Oce]


_HEX = r"[\da-fA-F]{2}(?:\s+[\da-fA-F]{2})*"
_FLAG_NAMES = {"fixup_flags": "fixup_flag_names", "fixup_flags_2": "fixup_flag_names_2"}


def _field(lines: Lines, fields: dict[str, object], seen: set[str]) -> None:
    row = lines.expect(r"([^:]+):\s*(.*)")
    key = row[1].lower().replace(" ", "_")
    if key in seen or key not in Oce.__annotations__ or key in _FLAG_NAMES.values():
        raise ValueError(f"Unexpected OCE field: {row[0]}")
    seen.add(key)
    value = row[2]
    if key == "encap" and not is_placeholder(value):
        if not re.fullmatch(_HEX, value):
            raise ValueError(f"Invalid encapsulation: {row[0]}")
        while more := lines.take(_HEX):
            value += " " + more[0]
    if key in _FLAG_NAMES:
        names = []
        while flag := lines.take(r"[A-Z][A-Z0-9_]+"):
            if not is_placeholder(flag[0]):
                names.append(flag[0])
        if names:
            fields[_FLAG_NAMES[key]] = names
    if not is_placeholder(value):
        fields[key] = _value(key, value, row[0])


def _value(key: str, value: str, line: str) -> str | int | None:
    if key in {"encap_len", "l3_mtu", "output_uidb"}:
        return counter_value(value, line)
    if key in {"interface_name", "efi_name"}:
        return interface(value)
    return value


def _oce(lines: Lines) -> Oce:
    lines.expect("=== OCE ===")
    row = lines.expect(rf"OCE Type:\s*([^,]+),\s*Number of children:\s*{NUMBER}")
    fields: dict[str, object] = {}
    if not is_placeholder(row[1]):
        fields["oce_type"] = row[1]
    if row[2]:
        fields["number_of_children"] = int(row[2])
    seen = {"oce_type", "number_of_children"}
    while lines.rows and lines.next_line != "=== OCE ===":
        _field(lines, fields, seen)
    return cast(Oce, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software evpn fp active encap-oce index (?P<oce_index>\d+) detail",
    doc_template="show platform software evpn fp active encap-oce"
    " index <oce-index> detail",
)
class ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailParser(
    BaseParser[
        ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailResult,
        "ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailResultWithNulls",
    ]
):
    """Parse EVPN encapsulation OCE details on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VXLAN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareEvpnFpActiveEncapOceIndexDetailResult:
        """Keep each OCE and its continuation rows together."""
        lines = Lines.from_rows(cli_lines(output))
        oces = [_oce(lines)]
        while lines.rows:
            oces.append(_oce(lines))
        return {"oces": oces}
