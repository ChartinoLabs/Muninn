"""Parse IOS-XR show mpls label table detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import without_prompt
from ._mpls import IP_ADDRESS, IP_PREFIX

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_label_table_detail import (
        ShowMplsLabelTableDetailResultWithNulls,
    )

TableNumber = Annotated[str, SchemaDoc("MPLS label table number.")]
LocalLabel = Annotated[str, SchemaDoc("Local MPLS label.")]
OwnerName = Annotated[str, SchemaDoc("Label owner as printed in the Owner column.")]


class Owner(TypedDict):
    """Label ownership and optional forwarding information."""

    state: str
    rewrite: str
    kind: NotRequired[str]
    version: NotRequired[int]
    start_label: NotRequired[int]
    size: NotRequired[int]
    app_notify: NotRequired[int]
    index: NotRequired[int]
    type: NotRequired[int]
    interface: NotRequired[str]
    next_hop: NotRequired[str]
    vrf: NotRequired[str]
    prefix: NotRequired[str]
    attributes: NotRequired[str]


Tables = dict[TableNumber, dict[LocalLabel, dict[OwnerName, Owner]]]


def _detail(entry: Owner, line: str) -> None:
    m = re.fullmatch(r"\(([^,]+), vers:(\d+), (.+)\)", line)
    if not m:
        raise ValueError(f"Invalid label detail: {line}")
    entry.update(kind=m[1], version=int(m[2]))
    data = m[3]
    if block := re.fullmatch(
        r"\(start_label=(\d+), size=(\d+)(?:, app_notify=(\d+))?", data
    ):
        entry.update(start_label=int(block[1]), size=int(block[2]))
        if block[3]:
            entry["app_notify"] = int(block[3])
    elif adj := re.fullmatch(
        rf"index=(\d+), type=(\d+), intf=(\S+), nh=({IP_ADDRESS})", data
    ):
        entry.update(
            index=int(adj[1]),
            type=int(adj[2]),
            interface=canonical_interface_name(adj[3], os=OS.CISCO_IOSXR),
            next_hop=adj[4],
        )
    elif prefix := re.fullmatch(rf"([^,]*), ({IP_PREFIX})", data):
        if prefix[1]:
            entry["vrf"] = prefix[1]
        entry["prefix"] = prefix[2]
    else:
        entry["attributes"] = data


def _owner(owners: dict[str, Owner], data: str) -> Owner:
    parts = re.split(r"\s{2,}", data)
    if len(parts) < 3:
        parts = data.split()
    if len(parts) != 3:
        raise ValueError(data)
    name, state, rewrite = parts
    if name in owners:
        raise ValueError(f"Duplicate label owner in {data}")
    owners[name] = Owner(state=state, rewrite=rewrite)
    return owners[name]


def _label_row(result: Tables, line: str) -> tuple[dict[str, Owner], Owner]:
    parts = line.split(maxsplit=2)
    if len(parts) != 3 or not parts[1].isdigit():
        raise ValueError(line)
    table, label, data = parts
    owners = result.setdefault(table, {}).setdefault(label, {})
    return owners, _owner(owners, data)


def _continuation(raw: str, owner_column: int, state_column: int) -> bool:
    """Recognize additional owners even when both columns are full."""
    start = len(raw) - len(raw.lstrip())
    line = raw.strip()
    if re.search(r":\s", line):
        return False
    parts = line.split()
    if start == state_column and len(parts) == 2:
        raise ValueError(f"Missing label owner: {line}")
    return start == owner_column and (
        re.search(r"\S\s{2,}", line) is not None
        or (len(parts) >= 2 and len(parts[0]) >= state_column - owner_column - 1)
    )


@register(OS.CISCO_IOSXR, "show mpls label table private")
@register(OS.CISCO_IOSXR, "show mpls label table detail")
class ShowMplsLabelTableDetailParser(
    BaseParser[Tables, "ShowMplsLabelTableDetailResultWithNulls"]
):
    """Parse mpls label table detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> Tables:
        """Return structured mpls label table detail data."""
        result: Tables = {}
        owners = None
        entry = None
        owner_column = None
        state_column = 0
        for raw in without_prompt(output).splitlines():
            line = raw.strip()
            raw = raw.expandtabs()
            if line.split() == ["Table", "Label", "Owner", "State", "Rewrite"]:
                owner_column = raw.index("Owner")
                state_column = raw.index("State")
                owners = entry = None
            elif owner_column is not None and re.match(r"\d+(?:\s|$)", line):
                owners, entry = _label_row(result, line)
            elif line.startswith("(") and ", vers:" in line:
                if entry is None or "kind" in entry:
                    raise ValueError(f"Missing label owner: {line}")
                _detail(entry, line)
            elif owner_column is not None and _continuation(
                raw, owner_column, state_column
            ):
                if owners is None:
                    raise ValueError(f"Missing table and label: {line}")
                entry = _owner(owners, line)
            elif owner_column is not None and re.fullmatch(
                r"(?=.*\s{2,})\S+\s+\d+\s+\S+\s+\S+\s+\S+", line
            ):
                # Column padding and a numeric label identify a bad table ID.
                raise ValueError(line)
        if owner_column is None:
            raise ValueError("Missing label table")
        return result
