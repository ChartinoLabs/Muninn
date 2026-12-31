"""Parse Extreme EXOS 'show sharing' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    boolean,
    heading,
    insert,
    lines,
    number,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_sharing import ShowSharingResultWithNulls


class Member(TypedDict):
    """Per-member load sharing and link status."""

    algorithm: NotRequired[str]
    agg_member: NotRequired[bool]
    link_state: str
    link_up_transitions: NotRequired[int]


class Trunk(TypedDict):
    """Group settings and members under one configured master."""

    current_master: NotRequired[str]
    agg_control: str
    min_active: NotRequired[int]
    below_min_active: NotRequired[bool]
    flags: NotRequired[str]
    members: dict[InterfaceName, Member]


class ShowSharingResult(TypedDict):
    """Load sharing groups and switch-wide algorithm settings."""

    trunks: dict[InterfaceName, Trunk]
    custom_algorithm_configuration: NotRequired[str]
    custom_hash_seed: NotRequired[str]
    number_of_load_sharing_trunks: int


_LEGACY = (
    "Config Current Agg Ld Share Ld Share Agg Link Link Up",
    "Master Master Control Algorithm Group Mbr State Transitions",
)
_MINIMUM = (
    "Config Current Agg Min Ld Share Flags Ld Share Agg Link Link Up",
    "Master Master Control Active Algorithm Group Mbr State Transitions",
)
_FLAGS = (
    "Config Current Agg Min Ld Share Ld Share Agg Link Link Up",
    "Master Master Control Active Algorithm Flags Group Mbr State Transitions",
)
_LINK = re.compile(r"(\S+)(?:\s+(\S+))?")


def _trunk(row: str, prefix: str, flags: str, minimum: bool) -> tuple[str, Trunk]:
    pattern = rf"({PORT})(?:\s+({PORT}))?\s+(\S+)"
    if minimum:
        pattern += r"\s+(<?)(\S+)"
    match = re.fullmatch(pattern, prefix)
    if not match:
        raise ValueError(f"Invalid sharing group: {row}")
    trunk = Trunk(agg_control=match[3], members={})
    if match[2]:
        trunk["current_master"] = port(match[2])
    if minimum and populated(match[5]):
        trunk["min_active"] = number(match[5], row)
        if match[4]:
            trunk["below_min_active"] = True
    if populated(flags):
        trunk["flags"] = flags
    return port(match[1]), trunk


def _member(row: str, header: str, algorithm: str) -> tuple[str, Member]:
    group, mbr, state = (header.index(key) for key in ("Group", "Mbr", "State"))
    name = row[group:mbr].strip()
    match = _LINK.fullmatch(row[state:].strip())
    if not match or not re.fullmatch(PORT, name) or len(algorithm.split()) > 1:
        raise ValueError(f"Invalid sharing member: {row}")
    member = Member(link_state=match[1])
    if populated(algorithm):
        member["algorithm"] = algorithm
    if populated(match[2]):
        member["link_up_transitions"] = number(match[2], row)
    if populated(agg := row[mbr:state].strip()):
        member["agg_member"] = boolean(agg, row, abbreviated=True)
    return port(name), member


def _trunks(data: list[str], header: str) -> dict[str, Trunk]:
    start = header.index("Algorithm")
    group = header.index("Group")
    minimum = "Active" in header
    trunks: dict[str, Trunk] = {}
    current = None
    for row in data:
        prefix = row[:start].strip()
        # Older headings place Flags on the first line in the same column.
        boundary = group - 6 if minimum else group
        flags = row[boundary:group].strip()
        if prefix:
            name, current = _trunk(row, prefix, flags, minimum)
            insert(trunks, name, current, row)
        elif current is None or flags:
            raise ValueError(f"Invalid sharing continuation: {row}")
        key, member = _member(row, header, row[start:boundary].strip())
        insert(current["members"], key, member, row)
    return trunks


@register(OS.EXTREME_EXOS, "show sharing")
class ShowSharingParser(BaseParser[ShowSharingResult, "ShowSharingResultWithNulls"]):
    """Parse 'show sharing'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSharingResult:
        """Parse the output of 'show sharing'."""
        rows = heading(lines(output), "Load Sharing Monitor")
        labels = _LEGACY
        if "Min" in rows[0]:
            labels = _MINIMUM if "Flags" in rows[0] else _FLAGS
        data, tail = table(heading(rows, *labels), "=+")
        if not tail or not (
            total := re.fullmatch(r"Number of load sharing trunks:\s+(\d+)", tail[-1])
        ):
            raise ValueError(f"Invalid load sharing total: {tail[-1:] or data}")
        result = ShowSharingResult(
            trunks=_trunks(data, rows[1]), number_of_load_sharing_trunks=int(total[1])
        )
        for row in tail[:-1]:
            if row.startswith("Custom Algorithm Configuration: "):
                if "custom_algorithm_configuration" in result:
                    raise ValueError(f"Duplicate configuration: {row}")
                result["custom_algorithm_configuration"] = row.split(": ", 1)[1]
            elif row.startswith("Custom Hash Seed: "):
                if "custom_hash_seed" in result:
                    raise ValueError(f"Duplicate hash seed: {row}")
                result["custom_hash_seed"] = row.split(": ", 1)[1]
            elif not re.match(
                r"(?:Link State:|Minimum Active:|Load Sharing Algorithm:|"
                r"(?:Distribution Mode )?Flags:|\s+(?:\(|\w - ))",
                row,
            ):
                raise ValueError(f"Invalid sharing footer: {row}")
        return result
