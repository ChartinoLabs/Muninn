"""Parse show sdwan policy access-list-counters on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._sdwan_tables import CounterName, PolicyCounter, cells, policy_counter, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_access_list_counters import (
        ShowSdwanPolicyAccessListCountersResultWithNulls,
    )


AccessList = Annotated[str, SchemaDoc("Access list name.")]


class ShowSdwanPolicyAccessListCountersResult(TypedDict):
    """Counters by access list and counter name."""

    access_lists: dict[AccessList, dict[CounterName, PolicyCounter]]


@register(OS.CISCO_IOSXE, "show sdwan policy ipv6 access-list-counters")
@register(OS.CISCO_IOSXE, "show sdwan policy access-list-counters")
class ShowSdwanPolicyAccessListCountersParser(
    BaseParser[
        ShowSdwanPolicyAccessListCountersResult,
        "ShowSdwanPolicyAccessListCountersResultWithNulls",
    ]
):
    """Parse show sdwan policy access-list-counters output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN, ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyAccessListCountersResult:
        """Read the CLI records and reject unexpected rows."""
        header, rows = table(output, "NAME COUNTER NAME PACKETS BYTES")
        result = ShowSdwanPolicyAccessListCountersResult(access_lists={})
        name = None
        while rows:
            line = rows.popleft()
            acl, key, packets, octets = cells(line, header)
            if acl:
                name = acl
                # The narrow NAME column wraps below the first counter row.
                if rows and re.fullmatch(r"-\S+", rows[0]):
                    name += rows.popleft()
            if name is None or not key:
                raise ValueError(f"Missing access list or counter: {line}")
            counter = policy_counter(packets, octets, line)
            add(result["access_lists"].setdefault(name, {}), key, counter, line)
        return result
