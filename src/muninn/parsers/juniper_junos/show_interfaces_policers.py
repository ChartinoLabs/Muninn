"""Parse Junos 'show interfaces policers <interface>' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    InterfaceStatus,
    insert,
    interface_name,
    status,
    status_columns,
    table_rows,
)
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_policers import (
        ShowInterfacesPolicersResultWithNulls,
    )


class ProtocolPolicers(TypedDict):
    """Policers assigned to one address family."""

    input_policer: NotRequired[str]
    output_policer: NotRequired[str]


class InterfacePolicers(InterfaceStatus):
    """Status and any protocol rows printed beneath this interface."""

    protocols: NotRequired[dict[AddressFamily, ProtocolPolicers]]


class ShowInterfacesPolicersResult(TypedDict):
    """Policer assignments by interface and protocol."""

    interfaces: dict[InterfaceName, InterfacePolicers]


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces policers (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show interfaces policers <interface>",
)
class ShowInterfacesPolicersParser(
    BaseParser[ShowInterfacesPolicersResult, "ShowInterfacesPolicersResultWithNulls"]
):
    """Read show interfaces policers <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesPolicersResult:
        """Associate indented policers with the last interface row."""
        heading, rows = table_rows(
            output,
            r"show interfaces policers \S+",
            "Interface Admin Link Proto Input Policer Output Policer",
        )
        interfaces: dict[str, InterfacePolicers] = {}
        entry = None
        indent = len(rows[0]) - len(rows[0].lstrip())
        for raw in rows:
            line = raw.lstrip()
            column = len(raw) - len(line)
            parts = line.split()
            if column == indent:
                parts = status_columns(line, heading.strip())
                if len(parts) != 3:
                    raise ValueError(f"Invalid interface row: {raw}")
                entry = InterfacePolicers(**status(parts[1], parts[2]))
                insert(interfaces, interface_name(parts[0]), entry, raw)
            elif (
                entry is not None
                and heading.index("Link") < column < heading.index("Input")
                and len(parts) <= 3
            ):
                policers = ProtocolPolicers()
                if len(parts) == 2 and raw.rindex(parts[1]) >= heading.index("Output"):
                    parts.insert(1, "")
                if len(parts) >= 2 and populated(parts[1]):
                    policers["input_policer"] = parts[1]
                if len(parts) == 3 and populated(parts[2]):
                    policers["output_policer"] = parts[2]
                insert(entry.setdefault("protocols", {}), parts[0], policers, raw)
            else:
                raise ValueError(f"Invalid policer row: {raw}")
        return {"interfaces": interfaces}
