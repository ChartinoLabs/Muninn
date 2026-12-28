"""Parse NX-OS show flogi database output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name, table_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_flogi_database import ShowFlogiDatabaseResultWithNulls

VsanId = Annotated[str, SchemaDoc("Virtual SAN number.")]
PortName = Annotated[str, SchemaDoc("Fibre Channel port worldwide name.")]


class Login(TypedDict):
    """Fibre Channel login and optional alias on the following line."""

    fcid: NotRequired[str]
    node_name: NotRequired[str]
    alias: NotRequired[str]


class ShowFlogiDatabaseResult(TypedDict):
    """Logins by interface, VSAN, and port worldwide name."""

    interfaces: dict[InterfaceName, dict[VsanId, dict[PortName, Login]]]
    total_flogi: NotRequired[int]


_WWN = r"(?:[\da-fA-F]{2}:){7}[\da-fA-F]{2}"
_MISSING = r"(?i:--?|n/a|none|unknown|not set)"
_ROW = re.compile(
    rf"(\S+)\s+(\d+)\s+(0x[\da-fA-F]+|{_MISSING})\s+({_WWN})(?:\s+({_WWN}|{_MISSING}))?"
)


def _login(m: re.Match[str]) -> Login:
    login = Login()
    if populated(m[3]):
        login["fcid"] = m[3]
    if populated(m[5]):
        login["node_name"] = m[5]
    return login


@register(OS.CISCO_NXOS, "show flogi database")
class ShowFlogiDatabaseParser(
    BaseParser[ShowFlogiDatabaseResult, "ShowFlogiDatabaseResultWithNulls"]
):
    """Parse show flogi database on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFlogiDatabaseResult:
        """Read the CLI output."""
        rows = table_lines(output, r"sh(?:ow)? flogi database")
        heading = next(rows, "")
        if " ".join(heading.split()) != "INTERFACE VSAN FCID PORT NAME NODE NAME":
            raise ValueError(f"Invalid login heading: {heading}")
        result = ShowFlogiDatabaseResult(interfaces={})
        current = None
        for line in rows:
            if m := _ROW.fullmatch(line):
                current = _login(m)
                port = interface_name(m[1], line)
                insert(
                    result["interfaces"].setdefault(port, {}).setdefault(m[2], {}),
                    m[4],
                    current,
                    line,
                )
            elif current is not None and (alias := re.fullmatch(r"\[(.+)\]", line)):
                if populated(alias[1]):
                    current["alias"] = alias[1]
                current = None
            elif total := re.fullmatch(
                rf"Total number of flogi = (\d+|{_MISSING})\.", line
            ):
                if total[1].isdecimal():
                    result["total_flogi"] = int(total[1])
                if extra := next(rows, ""):
                    raise ValueError(extra)
                break
            else:
                raise ValueError(line)
        if not result["interfaces"]:
            raise ValueError("Missing login rows")
        return result
