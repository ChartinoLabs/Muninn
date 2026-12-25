"""Common headers and LSA identities in detailed OSPFv3 databases."""

from collections.abc import Callable
from typing import NotRequired, TypedDict, TypeVar

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import AdvertisingRouter, LinkStateId

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines

T = TypeVar("T")


class LsaHeader(TypedDict):
    """Common fields in a link state advertisement."""

    age: NotRequired[int]
    ls_type: str
    sequence_number: str
    checksum: str
    length: int
    routing_bit: NotRequired[bool]
    options: NotRequired[str]


ROUTER = rf"OSPFv3 Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\S+) VRF (\S+)\)"


def read_table(
    lines: Lines, read_lsa: Callable[[Lines, LsaHeader], T]
) -> dict[LinkStateId, dict[AdvertisingRouter, T]]:
    """Read LSAs, including a routing bit that precedes the next age."""
    table: dict[str, dict[str, T]] = {}
    while lines.line.startswith(("Routing Bit", "LS age")):
        routing = lines.take("Routing Bit Set on this LSA")
        age = lines.require(rf"LS age:\s+{NUMBER}")
        options = lines.take(r"Options:\s+\((.+)\)")
        ls_type = lines.require(r"LS Type:\s+(.+)")[1]
        key = lines.require(r"Link State ID:\s+(\d+)")[1]
        router = lines.require(rf"Advertising Router:\s+({IPV4_ADDRESS})")
        records = table.setdefault(key, {})
        check_new(records, router[1], router[0])
        header = LsaHeader(
            ls_type=ls_type,
            sequence_number=lines.require(r"LS Seq Number:\s+([\da-fA-F]+)")[1],
            checksum=lines.require(r"Checksum:\s+(\S+)")[1],
            length=int(lines.require(r"Length:\s+(\d+)")[1]),
        )
        if age[1].isdecimal():
            header["age"] = int(age[1])
        if routing:
            header["routing_bit"] = True
        if options and not placeholder(options[1]):
            header["options"] = options[1]
        records[router[1]] = read_lsa(lines, header)
    if not table:
        raise ValueError(lines.line or "Missing OSPFv3 LSAs")
    return table
