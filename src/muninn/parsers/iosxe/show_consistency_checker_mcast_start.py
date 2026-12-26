"""Parse IOS-XE multicast consistency scan acknowledgments."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_consistency_checker_mcast_start import (
        ShowConsistencyCheckerMcastStartResultWithNulls,
    )


class ShowConsistencyCheckerMcastStartResult(TypedDict):
    """Scan type, run identifier, and command for checking completion."""

    check: NotRequired[str]
    layer: NotRequired[str]
    scan_type: str
    run_id: str
    status_command: str


@register(
    OS.CISCO_IOSXE,
    r"show consistency-checker mcast (?P<layer>[^\s|]+) start all",
    doc_template="show consistency-checker mcast <layer> start all",
)
@register(
    OS.CISCO_IOSXE,
    r"show consistency-checker mcast (?P<layer>[^\s|]+) start "
    r"(?P<address>(?!all\b|vrf\b|vlan\b)[^\s|]+)",
    doc_template="show consistency-checker mcast <layer> start <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show consistency-checker mcast (?P<layer>[^\s|]+) start "
    r"(?P<address>(?!all\b|vrf\b|vlan\b)[^\s|]+) (?P<source>[^\s|]+)",
    doc_template="show consistency-checker mcast <layer> start <address> <source>",
)
class ShowConsistencyCheckerMcastStartParser(
    BaseParser[
        ShowConsistencyCheckerMcastStartResult,
        "ShowConsistencyCheckerMcastStartResultWithNulls",
    ]
):
    """Parse full and single-entry scan acknowledgments."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowConsistencyCheckerMcastStartResult:
        """Read the scan description and verify the completion command."""
        lines = Lines("\n".join(cli_lines(output)))
        check = lines.value(r"Running (.+)\.\.\.")
        scan = lines.expect(
            r"(?:(\S+) multicast )?(.+?) scan started(?:\.| with) Run_id:\s*(\d+)"
        )
        status = lines.expect(
            r"Use '(show consistency-checker run-id (\d+) status)' "
            r"for completion status\."
        )
        lines.finish()
        if scan[3] != status[2]:
            raise ValueError(f"Mismatched run ID: {status[0]}")
        result = ShowConsistencyCheckerMcastStartResult(
            scan_type=scan[2], run_id=scan[3], status_command=status[1]
        )
        if check:
            result["check"] = check
        if scan[1]:
            result["layer"] = scan[1]
        return result
