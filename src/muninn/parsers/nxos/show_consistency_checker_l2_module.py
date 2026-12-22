"""Parse Layer 2 consistency checker results on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_consistency_checker_l2_module import (
        ShowConsistencyCheckerL2ModuleResultWithNulls,
    )

CheckName = Annotated[str, SchemaDoc("Consistency check name.")]


class Check(TypedDict):
    """Outcome of one named check."""

    status: str


class ShowConsistencyCheckerL2ModuleResult(TypedDict):
    """Named results and ordered diagnostics, including repeated errors."""

    checks: dict[CheckName, Check]
    diagnostics: NotRequired[list[str]]


@register(OS.CISCO_NXOS, r"show consistency-checker l2 module (?P<module>\d+)")
class ShowConsistencyCheckerL2ModuleParser(
    BaseParser[
        ShowConsistencyCheckerL2ModuleResult,
        "ShowConsistencyCheckerL2ModuleResultWithNulls",
    ]
):
    """Retain aborted checks even when the hardware unit is unavailable."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    _RESULT = re.compile(
        r"(.+?)\s*:\s*(PASSED|PASS|FAILED|FAIL|ABORTED|SKIPPED|NOT RUN|OK)",
        re.IGNORECASE,
    )

    @classmethod
    def parse(cls, output: str) -> ShowConsistencyCheckerL2ModuleResult:
        """Parse status lines separately from free-form diagnostics."""
        checks: dict[str, Check] = {}
        diagnostics: list[str] = []
        for line in output.splitlines():
            line = line.strip()
            if match := cls._RESULT.fullmatch(line):
                if match[1] in checks:
                    raise ValueError(f"Duplicate consistency check: {match[1]}")
                checks[match[1]] = Check(status=match[2])
            elif line:
                diagnostics.append(line)
        if not checks:
            raise ValueError("Missing L2 consistency check result")
        result = ShowConsistencyCheckerL2ModuleResult(checks=checks)
        if diagnostics:
            result["diagnostics"] = diagnostics
        return result
