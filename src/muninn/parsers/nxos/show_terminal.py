"""Parse 'show terminal' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._routing import MISSING, fields
from ._tables import NUMBER, lines, number_or_word

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_terminal import ShowTerminalResultWithNulls


class ShowTerminalResult(TypedDict, total=False):
    """Terminal identity, dimensions, timeout, and session settings."""

    tty: str
    type: str
    length_lines: int
    width_columns: int
    session_timeout_minutes: int | str
    event_manager_cli_event_bypass: str
    redirection_mode: str
    accounting_log_all_commands: str
    vlan_mutex_value: int
    vlan_batch_mode: str


_SETTINGS = (
    rf'TTY: (?P<tty>{MISSING}|\S+) Type: "(?P<type>[^"]*)"',
    rf"Length: (?P<length_lines>{NUMBER}) lines, "
    rf"Width: (?P<width_columns>{NUMBER}) columns",
    rf"Session Timeout: (?P<session_timeout_minutes>{MISSING}|\S+) minutes",
    r"Event Manager CLI event bypass: (?P<event_manager_cli_event_bypass>.+)",
    r"Redirection mode: (?P<redirection_mode>.+)",
    r"Accounting log all commands \(including show commands\): "
    r"(?P<accounting_log_all_commands>.+)",
    rf"Vlan mutex value: (?P<vlan_mutex_value>{NUMBER})",
    r"Vlan batch mode: (?P<vlan_batch_mode>.+)",
)


@register(OS.CISCO_NXOS, "show terminal")
class ShowTerminalParser(BaseParser[ShowTerminalResult, "ShowTerminalResultWithNulls"]):
    """Parse NX-OS terminal settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTerminalResult:
        """Read labeled settings, preserving the units of each dimension."""
        result = fields(
            list(lines(output)),
            _SETTINGS,
            length_lines=int,
            width_columns=int,
            vlan_mutex_value=int,
            session_timeout_minutes=number_or_word,
        )
        if not result:
            raise ValueError("No terminal settings")
        return cast(ShowTerminalResult, result)
