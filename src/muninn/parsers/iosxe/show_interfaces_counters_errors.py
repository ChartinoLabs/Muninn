"""Parse IOS-XE 'show interfaces counters errors' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_counters_errors import (
        ShowInterfacesCountersErrorsResultWithNulls,
    )

ErrorCounter = Annotated[
    str, SchemaDoc("Error counter name, such as `fcs_err` or `out_discards`.")
]

_COLUMNS = {
    "Align-Err": "align_err",
    "FCS-Err": "fcs_err",
    "Xmit-Err": "xmit_err",
    "Rcv-Err": "rcv_err",
    "UnderSize": "undersize",
    "OutDiscards": "out_discards",
    "Single-Col": "single_col",
    "Multi-Col": "multi_col",
    "Late-Col": "late_col",
    "Excess-Col": "excess_col",
    "Carri-Sen": "carri_sen",
    "Runts": "runts",
    "Giants": "giants",
    "OverSize": "oversize",
}


class ShowInterfacesCountersErrorsResult(TypedDict):
    """Parsed interfaces counters errors data."""

    interfaces: dict[InterfaceName, dict[ErrorCounter, int]]


@register(
    OS.CISCO_IOSXE,
    r"show interfaces(?: (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*))? counters errors",
    doc_template="show interfaces [<interface>] counters errors",
)
class ShowInterfacesCountersErrorsParser(
    BaseParser[
        ShowInterfacesCountersErrorsResult,
        "ShowInterfacesCountersErrorsResultWithNulls",
    ]
):
    """Parse 'show interfaces counters errors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesCountersErrorsResult:
        """Extract interfaces counters errors data."""
        interfaces: dict[str, dict[str, int]] = {}
        columns: list[str] = []
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] == "Port" and len(parts) > 1 and parts[1] in _COLUMNS:
                columns = [_COLUMNS.get(key, "") for key in parts[1:]]
                continue
            if not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)
            counters = interfaces.setdefault(name, {})
            if (
                not columns
                or "" in columns
                or len(set(columns)) != len(columns)
                or counters.keys() & columns
                or not all(
                    value.isdecimal() or is_placeholder(value) for value in parts[1:]
                )
            ):
                msg = f"Invalid error counter row: {line}"
                raise ValueError(msg)
            counters.update(
                (key, int(value))
                for key, value in zip(columns, parts[1:], strict=True)
                if not is_placeholder(value)
            )
        if not interfaces:
            msg = "No interface rows found"
            raise ValueError(msg)
        return {"interfaces": interfaces}
