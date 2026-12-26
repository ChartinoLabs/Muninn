"""Parse IOS-XE QFP ACL trees."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, counter_fields, is_placeholder
from ._qfp_datapath import read_counts, read_row
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_acl_tree import (  # noqa: E501
        ShowQfpAclTreeResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("ACL protocol.")]
AclId = Annotated[str, SchemaDoc("ACL ID.")]
QfpNumber = Annotated[str, SchemaDoc("Shared QFP number.")]
AceClassId = Annotated[str, SchemaDoc("ACE class ID.")]


class Ace(TypedDict, total=False):
    """Action fields for one ACE class."""

    action: int
    action_log: int
    action_dynamic: int
    action_idle_timeout: int


class SharedInstance(TypedDict, total=False):
    """Shared ACL instance and its ACEs."""

    reference_count: int
    sbs_handle: str
    fm_handle: int
    lookup_info_w0: str
    lookup_information_w1: int
    lookup_info_w1: str
    aces: dict[AceClassId, Ace]


class Acl(TypedDict):
    """Class group ID, reported counts, and shared hardware instances."""

    cgid: NotRequired[str]
    number_of_aces: NotRequired[int]
    number_of_hardware_instances: NotRequired[int]
    shared_instances: NotRequired[dict[QfpNumber, SharedInstance]]


class ShowQfpAclTreeResult(TypedDict):
    """ACL tree root and ACLs by protocol and ID."""

    acl_tree_root: str
    protocols: dict[Protocol, dict[AclId, Acl]]


_ACTIONS = {
    "ACE Action": "action",
    "ACE Action Log": "action_log",
    "ACE Action Dynamic": "action_dynamic",
    "ACE Action Idle Timeout": "action_idle_timeout",
}


def _shared(lines: list[str]) -> SharedInstance:
    rows = deque(lines)
    values: dict[str, str | int] = {}
    for label, key in (
        ("Reference Count Shared:", "reference_count"),
        ("SBS Handle Shared", "sbs_handle"),
        ("FM Handle Shared:", "fm_handle"),
        ("Lookup Info W0", "lookup_info_w0"),
        ("Lookup Information W1:", "lookup_information_w1"),
        ("Lookup Info W1", "lookup_info_w1"),
    ):
        if not rows or not " ".join(rows[0].split()).startswith(label):
            continue
        if label.endswith(":"):
            count = read_row(rows, rf"{label} {NUMBER}")
            if count[1] is not None:
                values[key] = int(count[1])
        else:
            word = read_row(rows, rf"{label} (\S+)")
            if not is_placeholder(word[1]):
                values[key] = word[1]
    entry = cast(SharedInstance, values)
    for header, actions in blocks(list(rows), r"ACE Class ID:\s*(\d+)"):
        ace = cast(Ace, counter_fields(actions, _ACTIONS))
        add(entry.setdefault("aces", {}), header[1], ace, header[0])
    return entry


def _acl(lines: list[str]) -> Acl:
    rows = deque(lines)
    cgid = read_row(rows, r"CGID: (\S+)")[1]
    acl = Acl(
        **read_counts(
            rows,
            (rf"Number of Aces: {NUMBER}", "number_of_aces"),
            (
                rf"Number of Hardware Instances: {NUMBER}",
                "number_of_hardware_instances",
            ),
        ),
    )
    if not is_placeholder(cgid):
        acl["cgid"] = cgid
    if rows:
        read_row(rows, "ACL Instances Shared:")
        for header, details in blocks(list(rows), r"QFP Number Shared:\s*(\d+)"):
            add(
                acl.setdefault("shared_instances", {}),
                header[1],
                _shared(details),
                header[0],
            )
    return acl


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature acl tree")
class ShowQfpAclTreeParser(
    BaseParser[ShowQfpAclTreeResult, "ShowQfpAclTreeResultWithNulls"]
):
    """Parse QFP ACL trees."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpAclTreeResult:
        """Read ACL trees from the CLI output."""
        rows = deque(cli_lines(output))
        root = read_row(rows, r"ACL Tree Root (\S+)")
        protocols: dict[str, dict[str, Acl]] = {}
        for proto, lines in blocks(list(rows), r"ACL Proto:\s*(\S+)"):
            if not lines:
                raise ValueError(f"Missing ACL ID for {proto[0]}")
            acls = protocols.setdefault(proto[1], {})
            for header, body in blocks(lines, r"ACL ID:\s*(\d+)"):
                add(acls, header[1], _acl(body), header[0])
        if not protocols:
            raise ValueError("Missing ACL protocols")
        return {"acl_tree_root": root[1], "protocols": protocols}
