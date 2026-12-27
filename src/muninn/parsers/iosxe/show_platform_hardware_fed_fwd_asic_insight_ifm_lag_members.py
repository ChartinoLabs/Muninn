"""Parse IOS-XE FED Insight LAG members."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    IDENTIFIER,
    SWITCH,
    SWITCH_DOC,
    LagGid,
    MemberIndex,
    Row,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ifm_lag_members import (  # noqa: E501
        ShowFedInsightIfmLagMembersResultWithNulls,
    )


class Sysport(TypedDict):
    """System port attributes."""

    sysport_gid: NotRequired[str]
    sysport_cookie: NotRequired[str]
    serdes: NotRequired[str]


class Member(TypedDict):
    """Forwarding state of a LAG member."""

    port_type: NotRequired[str]
    port_id: NotRequired[str]
    rx_enabled: NotRequired[bool | str]
    tx_enabled: NotRequired[bool | str]
    weight: NotRequired[float]
    empty_lag_port: NotRequired[bool | str]
    sysport: NotRequired[Sysport]


class ShowFedInsightIfmLagMembersResult(TypedDict):
    """LAG members."""

    members: dict[LagGid, dict[MemberIndex, Member]]


_HEADER = (
    "lag_gid member_index port_type port_id rx_enabled tx_enabled weight "
    "empty_lag_port sysport"
)
_SYSPORT = re.compile(
    rf"\{{'sysport_gid':\s*(?P<sysport_gid>{IDENTIFIER}|{PLACEHOLDER}),\s*"
    r"'sysport_cookie':\s*'(?P<sysport_cookie>[^']*)',\s*"
    r"'serdes':\s*'(?P<serdes>[^']*)'\}"
)


def _sysport(value: str) -> Sysport | None:
    if not (match := _SYSPORT.fullmatch(value)):
        raise ValueError(f"Invalid sysport: {value}")
    return Row(value, match.groupdict()).entry(Sysport) or None


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ifm_lag_members\((?P<lag_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ifm_lag_members(<lag-gid>)",
)
class ShowFedInsightIfmLagMembersParser(
    BaseParser[
        ShowFedInsightIfmLagMembersResult, "ShowFedInsightIfmLagMembersResultWithNulls"
    ]
):
    """Parse FED Insight LAG members."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIfmLagMembersResult:
        """Read the reported LAG members."""
        members: dict[str, dict[str, Member]] = {}
        for row in rows(output, _HEADER):
            group = members.setdefault(row.key("lag_gid"), {})
            index = row.key("member_index")
            add(group, index, row.entry(Member, sysport=_sysport), row.line)
        return {"members": members}
