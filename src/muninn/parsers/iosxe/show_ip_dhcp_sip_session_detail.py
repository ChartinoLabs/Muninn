"""Parse IOS-XE show ip dhcp sip session detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._dhcp import fields, missing
from ._fields import add, blocks, cli_lines
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_sip_session_detail import (
        ShowIpDhcpSipSessionDetailResultWithNulls,
    )


VrfId = Annotated[str, SchemaDoc("Session VRF ID.")]
ClientMac = Annotated[str, SchemaDoc("DHCP SIP client MAC address.")]


class DefaultConfigs(TypedDict):
    """Defaults printed for a session."""

    class_name: NotRequired[str]
    class_name_length: NotRequired[int]
    ip_domain: NotRequired[str]
    vrf_id: NotRequired[str]


class Session(TypedDict):
    """DHCP session context and transition history."""

    uid: NotRequired[str]
    sss_handle: NotRequired[str]
    aaa_uid: NotRequired[str]
    access_ie_handle: NotRequired[str]
    ip_session_handle: NotRequired[str]
    shdb_handle: NotRequired[str]
    current_state: NotRequired[str]
    last_state: NotRequired[str]
    last_event: NotRequired[str]
    last_to_last_state: NotRequired[str]
    last_to_last_event: NotRequired[str]
    access_interface: NotRequired[str]
    incoming_interface: NotRequired[str]
    elapsed_time_start: NotRequired[str]
    ip_address: NotRequired[str]
    elapsed_time_since_address_acked: NotRequired[str]
    vrf_id: NotRequired[str]
    ip_domain: NotRequired[str]
    circuit_id: NotRequired[str]
    remote_id: NotRequired[str]
    session_type: NotRequired[str]
    default_configs: NotRequired[DefaultConfigs]
    session_updated: NotRequired[bool]
    dynamic_sync: NotRequired[bool]


class ShowIpDhcpSipSessionDetailResult(TypedDict):
    """Reported session count and MAC contexts."""

    total_dhcp_session_count: NotRequired[int]
    sessions: dict[VrfId, dict[ClientMac, Session]]


_LABELS = {
    "UID": "uid",
    "SSS Hdl": "sss_handle",
    "AAA Uid": "aaa_uid",
    "Access IE Hdl": "access_ie_handle",
    "IP Session Hdl": "ip_session_handle",
    "SHDB Hdl": "shdb_handle",
    "Current State": "current_state",
    "Last State": "last_state",
    "Last Event": "last_event",
    "Last to Last State": "last_to_last_state",
    "Last to Last Event": "last_to_last_event",
    "Access interface": "access_interface",
    "Incoming interface": "incoming_interface",
    "Elapsed-time(start)": "elapsed_time_start",
    "IP Addr": "ip_address",
    "Elapsed-time since Addr acked": "elapsed_time_since_address_acked",
    "VRF ID": "vrf_id",
    "IP Domain": "ip_domain",
    "Circuit ID": "circuit_id",
    "Remote ID": "remote_id",
    "Session Type": "session_type",
    "Session updated": "session_updated",
    "Dynamic sync": "dynamic_sync",
}


def _defaults(lines: list[str]) -> DefaultConfigs:
    values = fields(
        lines,
        {"Class name": "class_name", "IP Domain": "ip_domain", "VRF ID": "vrf_id"},
    )
    if "class_name" not in values:
        return cast(DefaultConfigs, values)
    match = re.fullmatch(rf"(.*?)\s*\(len = {NUMBER}\)", values.pop("class_name"))
    if not match:
        raise ValueError(f"Invalid default class: {lines}")
    result = cast(DefaultConfigs, values)
    if match[2]:
        result["class_name_length"] = int(match[2])
    if not missing(match[1]):
        result["class_name"] = match[1]
    return result


def _session(lines: list[str]) -> Session:
    marker = "Default Configs are set as:"
    defaults = None
    if marker in lines:
        start = lines.index(marker)
        end = start + 1
        while end < len(lines) and lines[end].partition(":")[0].strip() in {
            "Class name",
            "IP Domain",
            "VRF ID",
        }:
            end += 1
        defaults = _defaults(lines[start + 1 : end])
        lines = lines[:start] + lines[end:]
    values: dict[str, object] = dict(fields(lines, _LABELS))
    for key in ("access_interface", "incoming_interface"):
        if key in values:
            values[key] = canonical_interface_name(str(values[key]), os=OS.CISCO_IOSXE)
    for key in ("session_updated", "dynamic_sync"):
        if key in values:
            if values[key] not in ("True", "False"):
                raise ValueError(f"Invalid session flag: {key} {values[key]}")
            values[key] = values[key] == "True"
    if defaults:
        values["default_configs"] = defaults
    return cast(Session, values)


@register(OS.CISCO_IOSXE, "show ip dhcp sip session detail")
class ShowIpDhcpSipSessionDetailParser(
    BaseParser[
        ShowIpDhcpSipSessionDetailResult, "ShowIpDhcpSipSessionDetailResultWithNulls"
    ]
):
    """Read session states and keep default settings separate."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSipSessionDetailResult:
        """Parse show ip dhcp sip session detail output."""
        lines = cli_lines(
            re.sub(
                r"Elapsed-time\s*\n\s*since Addr acked",
                "Elapsed-time since Addr acked",
                output,
            )
        )
        if len(lines) < 3 or not re.fullmatch(
            r"-+ +DHCP SIP Session Summary +-+", lines[0]
        ):
            raise ValueError("Missing DHCP SIP session summary")
        count = re.fullmatch(rf"Total DHCP Session Count:\s*{NUMBER}", lines[1])
        if not count or not SEPARATOR_DASH_RE.fullmatch(lines[2]):
            raise ValueError(f"Invalid DHCP SIP summary: {lines[1:3]}")
        result = ShowIpDhcpSipSessionDetailResult(sessions={})
        if count[1]:
            result["total_dhcp_session_count"] = int(count[1])
        for header, rows in blocks(
            lines[3:], rf"DHCP SIP Session context with MAC Address: ({MAC_ADDRESS})"
        ):
            entry = _session(rows)
            if "vrf_id" not in entry:
                raise ValueError(f"Missing session VRF ID: {header[0]}")
            add(
                result["sessions"].setdefault(entry["vrf_id"], {}),
                header[1],
                entry,
                header[0],
            )
        if not result["sessions"] and result.get("total_dhcp_session_count") != 0:
            raise ValueError("Missing DHCP SIP sessions")
        return result
