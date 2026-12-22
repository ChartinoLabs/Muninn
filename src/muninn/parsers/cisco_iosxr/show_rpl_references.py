"""Parser for 'show rpl <policy or set> <name> references' on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rpl_references import (
        ShowRplReferencesResultWithNulls,
    )

PolicyName = Annotated[str, SchemaDoc("Route policy name.")]
Usage = Annotated[str, SchemaDoc("Reference type, either `direct` or `indirect`.")]


class ReferenceCounts(TypedDict):
    """How many policies reference the object, by usage and by status."""

    direct: int
    indirect: int
    active: int
    inactive: int
    unused: int


class ShowRplReferencesResult(TypedDict):
    """Reference counts and the referencing policies.

    ``references`` maps each referencing route policy to its usage (direct or
    indirect) and that usage to the policy's status (ACTIVE, INACTIVE or UNUSED).
    """

    counts: ReferenceCounts
    references: NotRequired[dict[PolicyName, dict[Usage, str]]]


_COUNT_RE = re.compile(
    r"^\s*(?P<name>Direct|Indirect|ACTIVE|INACTIVE|UNUSED)\s+(?P<count>\d+)\s*$"
)
_ROW_RE = re.compile(
    r"^\s*(?P<usage>Direct|Indirect)\s+(?P<status>ACTIVE|INACTIVE|UNUSED)\s+(?P<policy>\S+)\s*$"
)
_LEGEND_RE = re.compile(
    r"^(?:Usage|Status) (?:Direct|Indirect|UNUSED|ACTIVE|INACTIVE) -- "
)
_HEADER_RE = re.compile(
    r"^\s*(?:Usage/Status\s+count|Usage\s+Status\s+Route-policy)\s*$"
)
_RULE_RE = re.compile(r"^\s*-+\s*$")
# IOS-XR prints the time before the reply, e.g. "Fri Dec 18 13:41:12.003 UTC".
_TIMESTAMP_RE = re.compile(
    r"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w+\s+\d+\s+\d+:\d+:\d+"
)


@register(
    OS.CISCO_IOSXR,
    r"show rpl (?P<kind>route-policy|prefix-set|as-path-set|community-set"
    r"|large-community-set|extcommunity-set (?:rt|soo|cost|bandwidth))"
    r" (?P<name>\S+) references",
    doc_template="show rpl <kind> <name> references",
)
class ShowRplReferencesParser(
    BaseParser["ShowRplReferencesResult", "ShowRplReferencesResultWithNulls"]
):
    """Parse which route policies reference an RPL policy or set.

    The reply with no references at all is treated as empty output by the runtime.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRplReferencesResult:
        """Parse the count table and the referencing policies."""
        counts: dict[str, int] = {}
        references: dict[str, dict[str, str]] = {}
        has_table = False
        for line in output.splitlines():
            if line.split() == ["Usage", "Status", "Route-policy"]:
                has_table = True
            if (
                not line.strip()
                or _LEGEND_RE.match(line)
                or _HEADER_RE.match(line)
                or _RULE_RE.match(line)
                or _TIMESTAMP_RE.match(line)
            ):
                continue
            if row := _ROW_RE.match(line):
                usages = references.setdefault(row["policy"], {})
                usage = row["usage"].lower()
                if usage in usages:
                    msg = f"Duplicate {usage} reference from {row['policy']}"
                    raise ValueError(msg)
                usages[usage] = row["status"]
            elif count := _COUNT_RE.match(line):
                counts[count["name"].lower()] = int(count["count"])
            else:
                msg = f"Unexpected line in RPL references output: {line.strip()!r}"
                raise ValueError(msg)
        missing = {"direct", "indirect", "active", "inactive", "unused"} - counts.keys()
        if missing:
            msg = f"Missing RPL reference counts: {', '.join(sorted(missing))}"
            raise ValueError(msg)
        result: ShowRplReferencesResult = {
            "counts": {
                "direct": counts["direct"],
                "indirect": counts["indirect"],
                "active": counts["active"],
                "inactive": counts["inactive"],
                "unused": counts["unused"],
            },
        }
        if references or has_table or not (counts["direct"] or counts["indirect"]):
            result["references"] = references
        return result
