"""Parse 'show vdc membership status' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vdc_membership_status import (
        ShowVdcMembershipStatusResultWithNulls,
    )


VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]


class Port(TypedDict):
    """Status and any explicit breakout marker."""

    status: NotRequired[str]
    breakout: NotRequired[bool]


class VdcMembership(TypedDict):
    """Port membership for a single VDC."""

    name: str
    interfaces: dict[InterfaceName, Port]


class ShowVdcMembershipStatusResult(TypedDict):
    """Interface assignments including unallocated ports."""

    vdcs: dict[VdcId, VdcMembership]


_HEADER = re.compile(r"vdc_id: (\d+) vdc_name: (\S+) interfaces:")
_PORT = re.compile(rf"({INTERFACE_NAME})(?:(\(b\))\s*|\s+|$)(.*)")


@register(OS.CISCO_NXOS, "show vdc membership status")
class ShowVdcMembershipStatusParser(
    BaseParser[ShowVdcMembershipStatusResult, "ShowVdcMembershipStatusResultWithNulls"]
):
    """Read port status and breakout flags within each VDC."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVdcMembershipStatusResult:
        """Parse 'show vdc membership status' output."""
        vdcs: dict[str, VdcMembership] = {}
        entry = None
        for line in lines(output, "show vdc membership status"):
            if (
                line == "Flags : b - breakout port"
                or line.split() == ["Port", "Status"]
                or SEPARATOR_DASH_SPACE_RE.fullmatch(line)
            ):
                continue
            if header := _HEADER.fullmatch(line):
                entry = VdcMembership(name=header[2], interfaces={})
                insert(vdcs, header[1], entry, line)
            elif entry is not None and (match := _PORT.fullmatch(line)):
                name = canonical_interface_name(match[1], os=OS.CISCO_NXOS)
                port = Port()
                if not placeholder(match[3]):
                    port["status"] = match[3]
                if match[2]:
                    port["breakout"] = True
                insert(entry["interfaces"], name, port, line)
            else:
                raise ValueError(f"Invalid VDC port row: {line}")
        if not vdcs:
            raise ValueError("No VDC membership")
        return ShowVdcMembershipStatusResult(vdcs=vdcs)
