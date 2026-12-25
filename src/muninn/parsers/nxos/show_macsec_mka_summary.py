"""Parse NX-OS 'show macsec mka summary' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos._fields import (
    add_field,
    interface_name,
    table_cells,
    table_lines,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_mka_summary import (
        ShowMacsecMkaSummaryResultWithNulls,
    )


class MkaSummary(TypedDict, total=False):
    """Operational cipher and policy for a MACsec interface."""

    status: str
    operational_cipher: str
    key_server: str
    macsec_policy: str
    keychain: str
    fallback_keychain: str


class ShowMacsecMkaSummaryResult(TypedDict):
    """MKA summary by interface."""

    interfaces: dict[InterfaceName, MkaSummary]


_HEADER = (
    "Interface Status Cipher (Operational) Key-Server "
    "MACSEC-policy Keychain Fallback-keychain"
)


@register(OS.CISCO_NXOS, "show macsec mka summary")
class ShowMacsecMkaSummaryParser(
    BaseParser[ShowMacsecMkaSummaryResult, "ShowMacsecMkaSummaryResultWithNulls"]
):
    """Parse 'show macsec mka summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaSummaryResult:
        """Read the CLI output."""
        interfaces: dict[str, MkaSummary] = {}
        positions: tuple[int, ...] = ()
        for line in table_lines(output, "show macsec mka summary"):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if " ".join(line.split()) == _HEADER:
                positions = tuple(
                    line.index(label)
                    for label in (
                        "Interface",
                        "Status",
                        "Cipher",
                        "Key-Server",
                        "MACSEC-policy",
                        "Keychain",
                        "Fallback-keychain",
                    )
                )
                continue
            port, *cells = table_cells(line, positions, status_column=1)
            row: dict[str, object] = {}
            for key, value in zip(MkaSummary.__annotations__, cells, strict=True):
                if value.lower() != "no keychain":
                    add_field(row, MkaSummary, key, value, line)
            insert(interfaces, interface_name(port, line), cast(MkaSummary, row), line)
        if not interfaces:
            raise ValueError("No MKA summary rows")
        return {"interfaces": interfaces}
