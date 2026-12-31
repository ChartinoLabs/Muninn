"""Parse Check Point Gaia 'fw stat' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.checkpoint_gaia._gaia_fields import insert, lines, table
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.fw_stat import FwStatResultWithNulls


Host = Annotated[str, SchemaDoc("Host enforcing the policy.")]
PolicyName = Annotated[str, SchemaDoc("Installed policy name.")]


class Policy(TypedDict):
    """Installation date and direction markers by interface."""

    date: str
    interfaces: dict[InterfaceName, list[str]]


class FwStatResult(TypedDict):
    """Installed policies by host and policy name."""

    hosts: dict[Host, dict[PolicyName, Policy]]


_ROW = re.compile(r"(\S+)\s+(.+?)\s+(\d{1,2}[a-zA-Z]{3}\d{4}\s+\d+:\d+:\d+)\s*:\s*(.+)")


def _directions(value: str, row: str) -> dict[str, list[str]]:
    interfaces: dict[str, list[str]] = {}
    for item in value.split():
        match = re.fullmatch(r"\[([<>])([^\[\]<>]+)\]", item)
        if not match or not populated(match[2]):
            raise ValueError(f"Invalid interface marker: {row}")
        name = canonical_interface_name(match[2], os=OS.CHECKPOINT_GAIA)
        directions = interfaces.setdefault(name, [])
        if match[1] in directions:
            raise ValueError(f"Duplicate interface marker: {row}")
        directions.append(match[1])
    return interfaces


@register(OS.CHECKPOINT_GAIA, "fw stat")
class FwStatParser(BaseParser[FwStatResult, "FwStatResultWithNulls"]):
    """Parse 'fw stat'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> FwStatResult:
        """Parse the output of 'fw stat'."""
        rows = lines(output, cls.command)
        hosts: dict[str, dict[str, Policy]] = {}
        for row in unwrap_names(table(rows, "HOST POLICY DATE")):
            match = _ROW.fullmatch(row.strip())
            if not match:
                start = rows[0].strip().index("POLICY")
                match = _ROW.fullmatch(row[:start] + " " + row[start:])
            if not match or not populated(match[1]):
                raise ValueError(f"Invalid firewall status: {row}")
            host, policy, date, markers = match.groups()
            entry = Policy(date=date, interfaces=_directions(markers, row))
            insert(hosts.setdefault(host, {}), policy, entry, row)
        return {"hosts": hosts}
