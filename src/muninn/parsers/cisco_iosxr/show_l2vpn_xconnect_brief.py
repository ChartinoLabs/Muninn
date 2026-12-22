"""Parse IOS-XR 'show l2vpn xconnect brief'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_xconnect_brief import SummaryWithNulls

CircuitType = Annotated[
    str, SchemaDoc("Attachment circuit type or pair of types separated by a slash.")
]
SectionName = Annotated[
    str,
    SchemaDoc("Cross-connect section heading, such as `Locally Switching` or `AToM`."),
]


class Counts(TypedDict):
    """Cross-connect state counts."""

    up: int
    down: int
    unresolved: int


class Section(TypedDict):
    """Cross-connect types and subtotals."""

    like_to_like: NotRequired[dict[CircuitType, Counts]]
    like_to_like_total: NotRequired[Counts]
    total: NotRequired[Counts]


class Summary(TypedDict):
    """Local and AToM switching counts."""

    sections: dict[SectionName, Section]
    total: NotRequired[Counts]


def _counts(values: list[str]) -> Counts:
    up, down, unresolved = map(int, values)
    return {"up": up, "down": down, "unresolved": unresolved}


def _section_row(section: Section, raw: str) -> None:
    line = raw.strip()
    name, *numbers = re.split(r"\s{2,}", line)
    if name != "Total" and not any(n.isdigit() for n in numbers):
        return
    counts = _counts(numbers)
    if name != "Total":
        rows = section.setdefault("like_to_like", {})
        if name in rows:
            raise ValueError(f"Repeated cross-connect type: {name}")
        rows[name] = counts
    elif len(raw) - len(raw.lstrip()) == 2:
        section["total"] = counts
    else:
        section["like_to_like_total"] = counts


@register(OS.CISCO_IOSXR, "show l2vpn xconnect brief")
class ShowL2vpnXconnectBriefParser(BaseParser[Summary, "SummaryWithNulls"]):
    """Parse l2vpn xconnect brief output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Summary:
        """Extract l2vpn xconnect brief data."""
        result: Summary = {"sections": {}}
        section: Section | None = None
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Total:"):
                match = re.fullmatch(
                    r"Total: (\d+) UP, (\d+) DOWN, (\d+) UNRESOLVED", line
                )
                if not match:
                    raise ValueError(line)
                result["total"] = _counts(list(match.groups()))
            elif line in {"Locally Switching", "AToM"}:
                if line in result["sections"]:
                    raise ValueError(f"Repeated section: {line}")
                section = {}
                result["sections"][line] = section
            elif line.split() == ["Like-to-Like", "UP", "DOWN", "UNR"]:
                header = True
                if section is not None:
                    section.setdefault("like_to_like", {})
            elif section is not None and raw.startswith("  "):
                _section_row(section, raw)
        if (
            not header
            and "total" not in result
            and not any(
                s.get("like_to_like") or "total" in s or "like_to_like_total" in s
                for s in result["sections"].values()
            )
        ):
            raise ValueError("Missing cross-connect counts")
        return result
