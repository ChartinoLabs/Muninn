"""Parse Linux iwlist <interface> scanning output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.iwlist_scanning import IwlistScanningResultWithNulls

CellId = Annotated[str, SchemaDoc("Cell number printed within this interface scan.")]
ElementName = Annotated[str, SchemaDoc("Security information element name.")]


class Security(TypedDict, total=False):
    """Cipher and authentication suites for one security information element."""

    version: int
    group_cipher: str
    pairwise_cipher_count: int
    pairwise_ciphers: list[str]
    authentication_suite_count: int
    authentication_suites: list[str]


class Cell(TypedDict):
    """An access point as seen in one scan."""

    address: str
    channel: NotRequired[int]
    frequency_ghz: NotRequired[float]
    quality: NotRequired[str]
    signal_level: NotRequired[str]
    signal_level_dbm: NotRequired[int]
    encryption_key: NotRequired[str]
    essid: NotRequired[str]
    protocol: NotRequired[str]
    mode: NotRequired[str]
    bit_rates_mbps: NotRequired[list[float]]
    bit_rates_gbps: NotRequired[list[float]]
    tsf: NotRequired[str]
    last_beacon_ms_ago: NotRequired[int]
    fm: NotRequired[str]
    rsn_ie: NotRequired[str]
    security: NotRequired[dict[ElementName, Security]]
    unknown_ies: NotRequired[list[str]]


class IwlistScanningResult(TypedDict):
    """Cells grouped by scanning interface."""

    interfaces: dict[InterfaceName, dict[CellId, Cell]]


def _set(entry: object, field: str, value: object, line: str) -> None:
    data = cast(dict[str, object], entry)
    if field in data:
        raise ValueError(line)
    data[field] = value


_MISSING = r"(?i:--?|n/a|none|unknown|not set)"
_COUNT = rf"(\d+|{_MISSING})"
_DECIMAL = rf"(\d+(?:\.\d+)?|{_MISSING})"


def _cipher(security: Security, line: str) -> None:
    if m := re.fullmatch(r"Group Cipher\s*:\s*(\S+)", line):
        if populated(m[1]):
            _set(security, "group_cipher", m[1], line)
    elif m := re.fullmatch(
        rf"(Pairwise Ciphers|Authentication Suites) \({_COUNT}\)\s*:\s*(.+)", line
    ):
        key = m[1].lower().replace(" ", "_")
        if populated(m[2]):
            _set(security, key[:-1] + "_count", int(m[2]), line)
        if populated(m[3]):
            _set(security, key, m[3].split(), line)
    else:
        raise ValueError(line)


def _rates(cell: Cell, line: str) -> None:
    for item in line.removeprefix("Bit Rates:").split(";"):
        if not (m := re.fullmatch(rf"{_DECIMAL} ([MG])b/s", item.strip())):
            raise ValueError(line)
        if not populated(m[1]):
            continue
        if m[2] == "M":
            cell.setdefault("bit_rates_mbps", []).append(float(m[1]))
        else:
            cell.setdefault("bit_rates_gbps", []).append(float(m[1]))


def _signal(cell: Cell, m: re.Match[str]) -> None:
    if populated(m[1]):
        _set(cell, "quality", m[1], m[0])
    if populated(m[2]):
        _set(cell, "signal_level_dbm", int(m[2]), m[0])
    elif populated(m[3]):
        _set(cell, "signal_level", m[3], m[0])


def _radio(cell: Cell, line: str) -> None:
    if m := re.fullmatch(rf"Frequency:{_DECIMAL} GHz(?: \(Channel {_COUNT}\))?", line):
        if populated(m[1]):
            _set(cell, "frequency_ghz", float(m[1]), line)
        if populated(m[2]):
            if "channel" in cell and cell["channel"] != int(m[2]):
                raise ValueError(line)
            cell["channel"] = int(m[2])
    elif m := re.fullmatch(rf"Channel:{_COUNT}", line):
        if populated(m[1]):
            _set(cell, "channel", int(m[1]), line)
    elif m := re.fullmatch(
        rf"Quality=(\d+/\d+|{_MISSING})\s+Signal level="
        rf"(?:(-?\d+|{_MISSING}) dBm|(\d+/\d+|{_MISSING}))",
        line,
    ):
        _signal(cell, m)
    elif m := re.fullmatch(rf"Extra: Last beacon: {_COUNT}ms ago", line):
        if populated(m[1]):
            _set(cell, "last_beacon_ms_ago", int(m[1]), line)
    else:
        raise ValueError(line)


def _field(cell: Cell, line: str) -> None:
    if m := re.fullmatch(r'ESSID:"(.*)"', line):
        if populated(m[1]):
            _set(cell, "essid", m[1], line)
    elif m := re.fullmatch(r"(Protocol|Mode|Encryption key):(.+)", line):
        if populated(m[2]):
            _set(cell, m[1].lower().replace(" ", "_"), m[2], line)
    elif m := re.fullmatch(r"Extra:(rsn_ie|fm|tsf)=(\S+)", line):
        if populated(m[2]):
            _set(cell, m[1], m[2], line)
    elif m := re.fullmatch(r"IE: Unknown: ([\da-fA-F]+)", line):
        cell.setdefault("unknown_ies", []).append(m[1])
    elif line.startswith("Bit Rates:"):
        _rates(cell, line)
    else:
        _radio(cell, line)


def _cell(cell: Cell, rows: list[str]) -> None:
    security = None
    for line in rows:
        if m := re.fullmatch(rf"IE: (.+) Version {_COUNT}", line):
            security = Security()
            if populated(m[2]):
                security["version"] = int(m[2])
            _set(cell.setdefault("security", {}), m[1], security, line)
        elif security is not None and line.startswith(
            ("Group Cipher", "Pairwise Ciphers", "Authentication Suites")
        ):
            _cipher(security, line)
        else:
            security = None
            _field(cell, line)


def _rows(output: str) -> list[str]:
    rows: list[str] = []
    for line in command_lines(output, re.compile(r"iwlist [\w.:-]+ scanning")):
        if rows and rows[-1].startswith("Bit Rates:") and re.match(r"\d+.*b/s", line):
            rows[-1] += "; " + line
        else:
            rows.append(line)
    return rows


@register(
    OS.LINUX,
    r"iwlist (?P<interface>[\w.:-]+) scanning",
    doc_template="iwlist <interface> scanning",
)
class IwlistScanningParser(
    BaseParser[IwlistScanningResult, "IwlistScanningResultWithNulls"]
):
    """Parse iwlist <interface> scanning on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> IwlistScanningResult:
        """Read the CLI output."""
        interfaces: dict[str, dict[str, Cell]] = {}
        cells = None
        cell = None
        fields: list[str] = []
        for line in _rows(output):
            if m := re.fullmatch(r"(\S+)\s+Scan completed :", line):
                if cell:
                    _cell(cell, fields)
                name = canonical_interface_name(m[1], os=OS.LINUX)
                cells = {}
                _set(interfaces, name, cells, line)
                cell = None
            elif cells is not None and (
                m := re.fullmatch(rf"Cell (\d+) - Address: ({MAC_ADDRESS_COLON})", line)
            ):
                if cell:
                    _cell(cell, fields)
                cell = Cell(address=m[2])
                _set(cells, m[1], cell, line)
                fields = []
            elif cell:
                fields.append(line)
            else:
                raise ValueError(line)
        if not cell or not all(interfaces.values()):
            raise ValueError("Missing scan cells")
        _cell(cell, fields)
        return {"interfaces": interfaces}
