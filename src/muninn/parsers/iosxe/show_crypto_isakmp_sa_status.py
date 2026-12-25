"""Parse IOS-XE `show crypto isakmp sa status` output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import has_value, table_fields
from muninn.parsers.iosxe.show_crypto_isakmp_sa import ConnectionId
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_isakmp_sa_status import (
        ShowCryptoIsakmpSaStatusResultWithNulls,
    )


DestinationAddress = Annotated[str, SchemaDoc("ISAKMP destination IP address.")]


class SlotAssociation(TypedDict):
    """Association with its slot in the filtered SA table."""

    dst: str
    src: str
    state: NotRequired[str]
    conn_id: int
    slot: NotRequired[int]
    status: NotRequired[str]


class ShowCryptoIsakmpSaStatusResult(TypedDict):
    """Connection IDs can repeat for different endpoints."""

    ipv4_sa: dict[
        ConnectionId, dict[DestinationAddress, dict[SourceAddress, SlotAssociation]]
    ]


_COMMAND = r"show crypto isakmp sa (?P<status>(?!(?:count|detail)\b)[\w-]+)"


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show crypto isakmp sa <status>",
)
class ShowCryptoIsakmpSaStatusParser(
    BaseParser[
        ShowCryptoIsakmpSaStatusResult, "ShowCryptoIsakmpSaStatusResultWithNulls"
    ]
):
    """Read show crypto isakmp sa status output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIsakmpSaStatusResult:
        """Parse the CLI output."""
        lines = report_lines(output, _COMMAND)
        lines.expect(r"IPv4\s+Crypto ISAKMP SA")
        header = lines.expect(r"dst\s+src\s+state\s+conn-id\s+slot\s+status")
        result = ShowCryptoIsakmpSaStatusResult(ipv4_sa={})
        while lines.rows:
            line = lines.rows.popleft()
            dst, src, state, conn, slot, status = table_fields(line, header[0])
            if not (
                re.fullmatch(IPV4_ADDRESS, dst)
                and re.fullmatch(IPV4_ADDRESS, src)
                and conn.isdecimal()
            ):
                raise ValueError(f"Invalid ISAKMP association: {line}")
            entry = SlotAssociation(dst=dst, src=src, conn_id=int(conn))
            if has_value(state):
                entry["state"] = state
            if has_value(slot):
                if not slot.isdecimal():
                    raise ValueError(f"Invalid ISAKMP slot: {line}")
                entry["slot"] = int(slot)
            if has_value(status):
                entry["status"] = status
            sources = result["ipv4_sa"].setdefault(conn, {}).setdefault(dst, {})
            add(sources, src, entry, line)
        if not result["ipv4_sa"]:
            raise ValueError("Missing ISAKMP associations")
        return result
