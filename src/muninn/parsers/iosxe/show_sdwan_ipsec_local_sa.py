"""Parser for 'show sdwan ipsec local-sa' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import (
    Color,
    TlocAddress,
    insert,
    read_cells,
    read_heading,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_ipsec_local_sa import (
        ShowSdwanIpsecLocalSaResultWithNulls,
    )


Spi = Annotated[str, SchemaDoc("Security parameter index.")]


class LocalSa(TypedDict):
    """Source endpoint and key hash for one security association."""

    source_ipv4: NotRequired[str]
    source_ipv6: NotRequired[str]
    source_port: NotRequired[int]
    key_hash: NotRequired[str]


class ShowSdwanIpsecLocalSaResult(TypedDict):
    """Local security associations grouped by TLOC address, color, and SPI."""

    local_sa: dict[TlocAddress, dict[Color, dict[Spi, LocalSa]]]


_FIELDS = {
    "source_ipv4": "ip",
    "source_ipv6": "token",
    "source_port": "number",
    "key_hash": "token",
}


@register(
    OS.CISCO_IOSXE,
    rf"show sdwan ipsec local-sa (?P<tloc_address>{IPV4_ADDRESS})",
    doc_template="show sdwan ipsec local-sa <tloc-address>",
)
class ShowSdwanIpsecLocalSaParser(
    BaseParser[ShowSdwanIpsecLocalSaResult, "ShowSdwanIpsecLocalSaResultWithNulls"]
):
    """Read ipsec local-sa output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanIpsecLocalSaResult:
        """Parse ipsec local-sa records."""
        rows = read_rows(output, r"sdwan ipsec local-sa \S+")
        heading = read_heading(
            rows,
            "SOURCE SOURCE SOURCE",
            "TLOC ADDRESS TLOC COLOR SPI IPv4 IPv6 PORT KEY HASH",
        )
        result = ShowSdwanIpsecLocalSaResult(local_sa={})
        while rows:
            match = read_row(rows, rf"({IPV4_ADDRESS})\s+(\S+)\s+(\d+)\s+(?P<cells>.+)")
            address, color, spi, _ = match.groups()
            entries = result["local_sa"].setdefault(address, {}).setdefault(color, {})
            insert(
                entries,
                spi,
                cast(LocalSa, read_cells(match, heading, _FIELDS)),
                match[0],
            )
        return result
