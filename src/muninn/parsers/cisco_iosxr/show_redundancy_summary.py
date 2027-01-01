"""Parser for 'show redundancy summary' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_redundancy_summary import (
        ShowRedundancySummaryResultWithNulls,
    )

PairType = Annotated[
    str, SchemaDoc("Redundancy pair type, either `node` or `proc_group`.")
]


class RedundancyPairEntry(TypedDict):
    """Schema for a single redundancy pair (one line of output).

    A pair represents either node-level (Active/Standby) or process-group-level
    (Primary/Backup) redundancy. Standby fields are absent when the device
    reports `N/A` for the standby/backup node. Readiness is absent when
    the row ends at `N/A`.
    """

    active_node: str
    active_role: str
    standby_node: NotRequired[str]
    standby_role: NotRequired[str]
    ready_status: NotRequired[str]
    nsr_status: NotRequired[str]


class ShowRedundancySummaryResult(TypedDict):
    """Schema for 'show redundancy summary' parsed output on IOS-XR.

    The output contains one or more redundancy pairs. Pairs are grouped by the
    type of redundancy they describe, derived from the role characters:

    - ``node`` — active/standby node-level pairs (roles A/S).
    - ``proc_group`` — primary/backup process-group-level pairs (roles P/B).

    Each group lists its pairs in printed order, because one active node can
    have several rows of the same type.

    Keying by pair type (rather than by readiness text) keeps the schema
    stable across ready / not-ready device states.
    """

    pairs: dict[PairType, list[RedundancyPairEntry]]


# Active and standby segments. The standby half is optional because the
# device emits a literal `N/A` (no parens, no role) for unresolved peers.
_ACTIVE_RE = re.compile(
    r"^\s*(?P<active_node>\S+)\((?P<active_role>[A-Z])\)\s+"
    r"(?:"
    r"(?P<standby_node>\S+)\((?P<standby_role>[A-Z])\)"
    r"|"
    r"(?P<standby_na>N/A)"
    r")"
    r"(?:\s+\((?P<status_block>[^)]+)\)|$)"
)
# Newer releases (seen on ASR 9000 with 7.11.x) print no role letters: the
# column headings name the roles, and the status text names the pair type.
_NO_ROLE_RE = re.compile(
    r"^\s*(?P<active_node>\d+/[^\s(]+)\s+"
    r"(?:(?P<standby_node>\d+/[^\s(]+)|(?P<standby_na>N/A))"
    r"(?:\s+\((?P<status_block>[^)]+)\))?\s*$"
)


@register(OS.CISCO_IOSXR, "show redundancy summary")
class ShowRedundancySummaryParser(
    BaseParser[ShowRedundancySummaryResult, "ShowRedundancySummaryResultWithNulls"]
):
    """Parser for 'show redundancy summary' command on Cisco IOS-XR.

    Parses active/standby node pairs, roles, and readiness status
    from the redundancy summary output.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    _ROLE_MAP: ClassVar[dict[str, str]] = {
        "A": "Active",
        "S": "Standby",
        "P": "Primary",
        "B": "Backup",
    }

    # Maps the active-side role letter to the pair-type key. Both pair members
    # share the level (A↔S are node-level, P↔B are process-group-level), so we
    # only need to look at the active letter.
    _PAIR_TYPE_MAP: ClassVar[dict[str, str]] = {
        "A": "node",
        "S": "node",
        "P": "proc_group",
        "B": "proc_group",
    }

    @classmethod
    def parse(cls, output: str) -> ShowRedundancySummaryResult:
        """Parse 'show redundancy summary' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed redundancy summary with the pairs of each type (``node`` /
            ``proc_group``).

        Raises:
            ValueError: If no redundancy pairs are found in the output.
        """
        pairs: dict[str, list[RedundancyPairEntry]] = {}

        lines = Lines(output)
        while lines.line:
            line = lines.require(r".+")[0]
            if match := _ACTIVE_RE.match(line):
                pair_type, entry = cls._pair_with_roles(match)
            elif match := _NO_ROLE_RE.fullmatch(line):
                pair_type, entry = _pair_without_roles(match)
            elif re.match(r"\d+/(?:[A-Za-z]|\d+/)|\S+\s+\d+/\S+\([A-Z]\)", line):
                raise ValueError(line)
            else:
                continue

            if match["status_block"]:
                _read_status(match, entry)
            pairs.setdefault(pair_type, []).append(entry)

        if not pairs:
            raise ValueError("No redundancy pairs found in output")
        return ShowRedundancySummaryResult(pairs=pairs)

    @classmethod
    def _pair_with_roles(cls, match: re.Match[str]) -> tuple[str, RedundancyPairEntry]:
        active = match["active_role"]
        if active not in cls._PAIR_TYPE_MAP or any(
            node and not re.fullmatch(r"[^()\s]+/[^()\s]+", node)
            for node in (match["active_node"], match["standby_node"])
        ):
            raise ValueError(match[0])
        entry = RedundancyPairEntry(
            active_node=match["active_node"], active_role=cls._ROLE_MAP[active]
        )
        if match["standby_node"]:
            entry["standby_node"] = match["standby_node"]
            standby = match["standby_role"]
            entry["standby_role"] = cls._ROLE_MAP.get(standby, standby)
        return cls._PAIR_TYPE_MAP[active], entry


def _pair_without_roles(match: re.Match[str]) -> tuple[str, RedundancyPairEntry]:
    """Build a pair from a row without role letters, typed by its status text."""
    status = match.group("status_block")
    proc_group = (status or "").strip().lower().startswith("proc group")
    active, standby = ("Primary", "Backup") if proc_group else ("Active", "Standby")
    entry: RedundancyPairEntry = {
        "active_node": match.group("active_node"),
        "active_role": active,
    }
    if match.group("standby_node") is not None:
        entry["standby_node"] = match.group("standby_node")
        entry["standby_role"] = standby
    return ("proc_group" if proc_group else "node"), entry


def _read_status(match: re.Match[str], entry: RedundancyPairEntry) -> None:
    """Read readiness and the optional NSR suffix without losing a partial row."""
    head, sep, tail = match["status_block"].partition(",")
    if not head.strip():
        raise ValueError(match[0])
    entry["ready_status"] = head.strip()
    if sep and tail.lstrip().startswith("NSR:"):
        nsr = re.fullmatch(r"\s*NSR:\s*(\S.*)", tail)
        if not nsr:
            raise ValueError(match[0])
        entry["nsr_status"] = nsr[1].strip()
