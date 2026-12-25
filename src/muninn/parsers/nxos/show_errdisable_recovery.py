"""Parse NX-OS 'show errdisable recovery' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_errdisable_recovery import (
        ShowErrdisableRecoveryResultWithNulls,
    )

Reason = Annotated[str, SchemaDoc("ErrDisable reason.")]


class ShowErrdisableRecoveryResult(TypedDict):
    """Recovery timer status by reason and the printed timer interval."""

    reasons: dict[Reason, str]
    timer_interval: NotRequired[int]


@register(OS.CISCO_NXOS, "show errdisable recovery")
class ShowErrdisableRecoveryParser(
    BaseParser[ShowErrdisableRecoveryResult, "ShowErrdisableRecoveryResultWithNulls"]
):
    """Parse 'show errdisable recovery'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowErrdisableRecoveryResult:
        """Read the CLI output."""
        reasons: dict[str, str] = {}
        timer_seen = False
        result: ShowErrdisableRecoveryResult = {"reasons": reasons}
        status_column = None
        for line in lines(output, r"sh(?:ow)? errdisable recovery"):
            if re.fullmatch(r"ErrDisable Reason\s+Timer Status", line):
                status_column = line.index("Timer Status")
                continue
            if re.fullmatch(r"-+\s+-+", line):
                continue
            if timer := re.fullmatch(r"Timer interval:\s*(\S+)", line):
                if timer_seen:
                    raise ValueError(f"Duplicate timer: {line}")
                timer_seen = True
                if value := counts(("timer_interval",), [timer[1]], line):
                    result["timer_interval"] = value["timer_interval"]
            elif status_column and len(line) > status_column:
                reason = line[:status_column].strip()
                state = line[status_column:].strip()
                if not reason or not state:
                    raise ValueError(f"Invalid recovery row: {line}")
                insert(reasons, reason, state, line)
            else:
                raise ValueError(f"Invalid recovery row: {line}")
        if not reasons:
            raise ValueError("Incomplete recovery table")
        return result
