"""Parse IOS-XE FED Insight IPsec sessions."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    associations,
    device_id,
    insight_lines,
    table,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ipsec_session_oid import (  # noqa: E501
        ShowFedInsightIpsecSessionOidResultWithNulls,
    )


SessionOid = Annotated[str, SchemaDoc("Session object ID.")]


class Session(TypedDict):
    """IPsec sessions."""

    direction: NotRequired[str]
    security_system_port_gid: NotRequired[str]
    security_system_port_cookie: NotRequired[str]
    security_associations: NotRequired[list[str]]


class ShowFedInsightIpsecSessionOidResult(TypedDict):
    """IPsec sessions."""

    device_id: NotRequired[str]
    sessions: dict[SessionOid, Session]


_HEADER = (
    "session_oid direction security_system_port_gid "
    "security_system_port_cookie security_associations"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ipsec_session_oid",
    doc_template=SWITCH_DOC + "ipsec_session_oid",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"ipsec_session_oid",
    doc_template=MODE_DOC + "ipsec_session_oid",
)
class ShowFedInsightIpsecSessionOidParser(
    BaseParser[
        ShowFedInsightIpsecSessionOidResult,
        "ShowFedInsightIpsecSessionOidResultWithNulls",
    ]
):
    """Parse FED Insight IPsec sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpsecSessionOidResult:
        """Read the reported IPsec sessions."""
        lines = insight_lines(output)
        identifier = device_id(lines)
        sessions: dict[str, Session] = {}
        for row in table(lines, _HEADER):
            gid = row.key("session_oid")
            entry = row.entry(Session, security_associations=associations)
            add(sessions, gid, entry, row.line)
        lines.finish()
        result = ShowFedInsightIpsecSessionOidResult(sessions=sessions)
        if identifier is not None:
            result["device_id"] = identifier
        return result
