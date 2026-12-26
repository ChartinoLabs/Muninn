"""Parse Cisco ASA ``show xlate``."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import is_unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_xlate import ShowXlateResultWithNulls


class Translation(TypedDict):
    """A translation can repeat with a different idle time."""

    type: str
    from_interface: str
    from_addresses: list[str]
    to_interface: str
    to_address: str
    flags: NotRequired[str]
    idle: str
    timeout: str


class ShowXlateResult(TypedDict):
    """Current, peak, and ordered translations."""

    in_use: int
    most_used: int
    translations: list[Translation]


_ADDRESS = IPV4_ADDRESS + r"(?:/\d+)?"
_ROW = re.compile(
    rf"(\S+) from (\S+?):({_ADDRESS}(?:,\s*{_ADDRESS})*) to (\S+?):({_ADDRESS}) "
    r"flags(?: (\S+))? idle (\S+) timeout (\S+)"
)


def _translation(line: str) -> Translation:
    if not (m := _ROW.fullmatch(line)):
        raise ValueError(f"Invalid translation: {line}")
    entry = Translation(
        type=m[1],
        from_interface=canonical_interface_name(m[2], os=OS.CISCO_ASA),
        from_addresses=re.split(r",\s*", m[3]),
        to_interface=canonical_interface_name(m[4], os=OS.CISCO_ASA),
        to_address=m[5],
        idle=m[7],
        timeout=m[8],
    )
    if m[6] and not is_unset(m[6]):
        entry["flags"] = m[6]
    return entry


@register(OS.CISCO_ASA, "show xlate")
class ShowXlateParser(BaseParser[ShowXlateResult, "ShowXlateResultWithNulls"]):
    """Parser for Cisco ASA ``show xlate``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowXlateResult:
        """Parse ``show xlate`` CLI output."""
        lines = cli_lines(output)
        if not lines or not (
            counts := re.fullmatch(r"(\d+) in use, (\d+) most used", lines[0])
        ):
            raise ValueError("Missing translation counts")
        rows: list[Translation] = []
        pending = ""
        for line in lines[1:]:
            if re.fullmatch(r"Flags: \w - \w+(?:, \w - \w+)*|e - extended", line):
                continue
            pending = (pending + " " + line).strip()
            if " timeout " in line:
                rows.append(_translation(pending))
                pending = ""
        if pending:
            raise ValueError(f"Incomplete translation: {pending}")
        if not rows:
            raise ValueError("Missing translations")
        return {
            "in_use": int(counts[1]),
            "most_used": int(counts[2]),
            "translations": rows,
        }
