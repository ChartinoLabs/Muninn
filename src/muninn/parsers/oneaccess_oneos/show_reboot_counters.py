"""Parse OneAccess OneOS 'show reboot counters' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines
from muninn.parsers.oneaccess_oneos._oneos_fields import COUNT, insert, present, require
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_reboot_counters import (
        ShowRebootCountersResultWithNulls,
    )

Reason = Annotated[str, SchemaDoc("Reboot counter label.")]


class ShowRebootCountersResult(TypedDict):
    """Reboot cause and counters by reason."""

    device: str
    serial_number: str
    last_reboot_cause: str
    counters: dict[Reason, int]
    software_reboots: NotRequired[dict[Reason, int]]
    spurious_power_failures: NotRequired[int]


@register(OS.ONEACCESS_ONEOS, "show reboot counters")
class ShowRebootCountersParser(
    BaseParser[ShowRebootCountersResult, "ShowRebootCountersResultWithNulls"]
):
    """Parse 'show reboot counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowRebootCountersResult:
        """Read reboot cause and counters by reason."""
        rows = cli_lines(output, cls.command)
        if len(rows) < 4:
            raise ValueError(f"Incomplete reboot status: {rows}")
        head = require(r"Reboot status for device (.+) S/N (\S+)", rows[0].strip())
        cause = require(r"Last Reboot Cause\s*:\s*(.+)", rows[1].strip())
        require(r"Reboot Counters\s*:", rows[2].strip())
        result = ShowRebootCountersResult(
            device=head[1],
            serial_number=head[2],
            last_reboot_cause=cause[1],
            counters={},
        )
        for row in rows[3:]:
            if m := re.fullmatch(
                rf"Since startup, spurious Power Fail has occured ({COUNT}) time\(s\)",
                row.strip(),
            ):
                if present(m[1]):
                    insert(
                        cast(dict, result), "spurious_power_failures", int(m[1]), row
                    )
            else:
                m = require(rf"(.+?)\s*:\s*({COUNT})", row.strip())
                if not present(m[2]):
                    continue
                counters = (
                    result.setdefault("software_reboots", {})
                    if row[0].isspace()
                    else result["counters"]
                )
                insert(counters, m[1], int(m[2]), row)
        return result
