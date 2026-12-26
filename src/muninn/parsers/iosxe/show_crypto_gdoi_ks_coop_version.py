"""Cooperative IOS-XE GDOI key server versions."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._gdoi import GdoiLines, expect_header, insert, present
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_ks_coop_version import (
        ShowCryptoGdoiKsCoopVersionResultWithNulls,
    )

ClientName = Annotated[str, SchemaDoc("Cooperative key server client name.")]


class Client(TypedDict, total=False):
    """Version reported by a named client."""

    version: str


class ShowCryptoGdoiKsCoopVersionResult(TypedDict, total=False):
    """Infrastructure and client versions."""

    infra_version: str
    clients: dict[ClientName, Client]


@register(OS.CISCO_IOSXE, "show crypto gdoi ks coop version")
class ShowCryptoGdoiKsCoopVersionParser(
    BaseParser[
        ShowCryptoGdoiKsCoopVersionResult, "ShowCryptoGdoiKsCoopVersionResultWithNulls"
    ]
):
    """Parse cooperative key server version information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoGdoiKsCoopVersionResult:
        """Index each client by its printed name."""
        lines = GdoiLines(output, cls.command)
        result = ShowCryptoGdoiKsCoopVersionResult()
        if version := lines.value(r"Cooperative key server infra Version\s*:\s*(.*)"):
            result["infra_version"] = version
        while lines.rows:
            row = expect_header(lines, r"Client\s*:\s*(\S+)\s+Version\s*:\s*(.*)")
            client = Client()
            if present(row[2]):
                client["version"] = row[2]
            insert(result.setdefault("clients", {}), row[1], client, row[0])
        if not result:
            raise ValueError("Missing key server versions")
        return result
