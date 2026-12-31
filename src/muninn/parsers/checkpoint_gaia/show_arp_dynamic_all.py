"""Parse Check Point Gaia 'show arp dynamic all' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import lines, table
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_arp_dynamic_all import (
        ShowArpDynamicAllResultWithNulls,
    )


class ShowArpDynamicAllResult(TypedDict):
    """Dynamic MAC addresses by neighbor IP address."""

    entries: dict[NeighborAddress, list[str]]


_ROW = re.compile(rf"({IPV4_ADDRESS})(?:\s+(.+))?")


@register(OS.CHECKPOINT_GAIA, "show arp dynamic all")
class ShowArpDynamicAllParser(
    BaseParser[ShowArpDynamicAllResult, "ShowArpDynamicAllResultWithNulls"]
):
    """Parse 'show arp dynamic all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpDynamicAllResult:
        """Parse the output of 'show arp dynamic all'."""
        rows = lines(output, cls.command)
        title = (
            "Dynamic Arp Parameters"
            if " ".join(rows[0].split()) == "Dynamic Arp Parameters"
            else None
        )
        entries: dict[str, list[str]] = {}
        unresolved: set[str] = set()
        for row in table(rows, "IP Address Mac Address", title=title):
            match = _ROW.fullmatch(row.strip())
            if not match:
                raise ValueError(f"Invalid ARP row: {row}")
            address, mac = match.groups()
            bindings = entries.setdefault(address, [])
            if not populated(mac):
                if address in unresolved:
                    raise ValueError(f"Duplicate ARP binding: {row}")
                unresolved.add(address)
                continue
            if not MAC_ADDRESS_COLON_RE.fullmatch(mac):
                raise ValueError(f"Invalid ARP row: {row}")
            if mac in bindings:
                raise ValueError(f"Duplicate ARP binding: {row}")
            bindings.append(mac)
        return {"entries": entries}
