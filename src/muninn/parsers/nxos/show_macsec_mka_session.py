"""Parse NX-OS 'show macsec mka session' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert
from muninn.parsers.nxos._fields import (
    add_field,
    interface_name,
    table_cells,
    table_lines,
)
from muninn.patterns import INTERFACE_ARGUMENT, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_mka_session import (
        ShowMacsecMkaSessionResultWithNulls,
    )


class MkaSession(TypedDict, total=False):
    """Local secure channel and key server status."""

    local_tx_sci: str
    peers: int
    status: str
    key_server: str
    auth_mode: str


class ShowMacsecMkaSessionResult(TypedDict):
    """MKA sessions and reported totals."""

    interfaces: dict[InterfaceName, MkaSession]
    total_sessions: NotRequired[int]
    secured_sessions: NotRequired[int]
    pending_sessions: NotRequired[int]


_TOTALS = {
    "Total Number of Sessions": "total_sessions",
    "Secured Sessions": "secured_sessions",
    "Pending Sessions": "pending_sessions",
}
_COLUMNS = ("local_tx_sci", "peers", "status", "key_server", "auth_mode")


@register(
    OS.CISCO_NXOS,
    rf"show macsec mka session interface (?P<interface>(?!.*[|]){INTERFACE_ARGUMENT})",
    doc_template="show macsec mka session interface <interface>",
)
@register(OS.CISCO_NXOS, "show macsec mka session")
class ShowMacsecMkaSessionParser(
    BaseParser[ShowMacsecMkaSessionResult, "ShowMacsecMkaSessionResultWithNulls"]
):
    """Parse 'show macsec mka session'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaSessionResult:
        """Read the CLI output."""
        interfaces: dict[str, MkaSession] = {}
        data: dict[str, object] = {"interfaces": interfaces}
        positions: tuple[int, ...] = ()
        for line in table_lines(
            output,
            rf"show\s+macsec\s+mka\s+session(?:\s+interface\s+{INTERFACE_ARGUMENT})?",
        ):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if (
                " ".join(line.split())
                == "Interface Local-TxSCI # Peers Status Key-Server Auth Mode"
            ):
                positions = tuple(
                    line.index(label)
                    for label in (
                        "Interface",
                        "Local-TxSCI",
                        "#",
                        "Status",
                        "Key-Server",
                        "Auth",
                    )
                )
                continue
            label, separator, value = line.partition(":")
            if separator and label.strip() in _TOTALS:
                key = _TOTALS[label.strip()]
                for field, count in counts((key,), [value.strip()], line).items():
                    insert(data, field, count, line)
                continue
            cells = table_cells(line, positions, status_column=3)
            row: dict[str, object] = {}
            for key, value in zip(_COLUMNS, cells[1:], strict=True):
                add_field(row, MkaSession, key, value, line)
            insert(
                interfaces, interface_name(cells[0], line), cast(MkaSession, row), line
            )
        if not interfaces:
            raise ValueError("No MKA sessions")
        return cast(ShowMacsecMkaSessionResult, data)
