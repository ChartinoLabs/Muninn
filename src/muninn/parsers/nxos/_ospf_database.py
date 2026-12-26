"""Section headings and LSA headers shared by the OSPF database detail commands."""

import re
from collections.abc import Callable
from typing import NotRequired, TypedDict, TypeVar

from muninn.patterns import IPV4_ADDRESS

from ._routing import MISSING, blocks, fields, insert, present

PROCESS = re.compile(
    rf"OSPF Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+) VRF (\S+)\)"
)
_AGE = re.compile(rf"LS age: (\d+|{MISSING})")
_HEADER = (
    r"Options: (?P<options>\S+) \((?P<options_description>.+)\)",
    r"LS Type: (?P<ls_type>.+)",
    rf"Link State ID: (?P<link_id>{IPV4_ADDRESS})"
    r"(?: \((?P<link_id_description>.+)\))?",
    rf"Advertising Router: (?P<advertising_router>{IPV4_ADDRESS})",
    r"LS Seq Number: (?P<seq>\S+)",
    r"Checksum: (?P<checksum>\S+)",
    r"Length: (?P<length>\S+)",
)


class Lsa(TypedDict):
    """Common fields of a detailed link state advertisement."""

    age: NotRequired[int]
    options: NotRequired[str]
    options_description: NotRequired[str]
    ls_type: str
    link_id_description: NotRequired[str]
    seq: NotRequired[str]
    checksum: NotRequired[str]
    length: NotRequired[int]


_T = TypeVar("_T")


def lsas(
    lines: list[str],
    parse: Callable[[dict[str, object], list[str]], _T],
    *,
    extra_header: tuple[str, ...] = (),
) -> dict[str, dict[str, _T]]:
    """Key each LSA by link state ID and advertising router."""
    result: dict[str, dict[str, _T]] = {}
    patterns = _HEADER + extra_header
    for age, body in blocks(lines, _AGE):
        end = 0
        while end < len(body) and any(
            re.fullmatch(pattern, body[end]) for pattern in patterns
        ):
            end += 1
        entry = fields(body[:end], patterns, length=int)
        if not {"link_id", "advertising_router", "ls_type"} <= entry.keys():
            raise ValueError(f"Incomplete LSA header: {body}")
        if present(age[1]):
            entry["age"] = int(age[1])
        link_id = str(entry.pop("link_id"))
        router = str(entry.pop("advertising_router"))
        insert(
            result.setdefault(link_id, {}),
            router,
            parse(entry, body[end:]),
            f"Link State ID: {link_id}, Advertising Router: {router}",
        )
    return result
