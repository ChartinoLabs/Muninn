"""Parser for 'show esmc' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._timing import present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_esmc import ShowEsmcResultWithNulls


class EsmcAdminConfig(TypedDict):
    """Schema for ESMC administrative configurations."""

    mode: NotRequired[str]
    esmc_tx: NotRequired[str]
    esmc_rx: NotRequired[str]
    ql_rx: NotRequired[str]
    ql_tx: NotRequired[str]
    ql_rx_configured: NotRequired[str]
    ql_tx_configured: NotRequired[str]


class EsmcOperStatus(TypedDict):
    """Schema for ESMC operational status."""

    port_status: NotRequired[str]
    ql_receive: NotRequired[str]
    ql_transmit: NotRequired[str]
    ql_rx_overrided: NotRequired[str]
    esmc_information_rate: NotRequired[str]
    esmc_expiry: NotRequired[str]


class EsmcInterfaceEntry(TypedDict):
    """Schema for a single interface ESMC entry."""

    admin: NotRequired[EsmcAdminConfig]
    oper: NotRequired[EsmcOperStatus]


class ShowEsmcResult(TypedDict):
    """Schema for 'show esmc' parsed output."""

    interfaces: dict[InterfaceName, EsmcInterfaceEntry]


_INTERFACE_RE = re.compile(r"^Interface\s*:\s*(?P<interface>\S+)", re.IGNORECASE)
_MODE_RE = re.compile(r"^\s*Mode\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_ESMC_TX_RE = re.compile(r"^\s*ESMC\s+TX\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_ESMC_RX_RE = re.compile(r"^\s*ESMC\s+RX\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_QL_RX_RE = re.compile(r"^\s*QL\s+RX\s+configured\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_QL_TX_RE = re.compile(r"^\s*QL\s+TX\s+configured\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_QL_RE = re.compile(r"^\s*QL\s+(RX|TX)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_QL_TRANSMIT_RE = re.compile(r"^\s*QL\s+Transmit\s*:\s*(.+?)\s*$", re.IGNORECASE)
_QL_OVERRIDE_RE = re.compile(r"^\s*QL\s+rx\s+overrided\s*:\s*(.+?)\s*$", re.IGNORECASE)
_PORT_STATUS_RE = re.compile(r"^\s*Port\s+status\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_QL_RECEIVE_RE = re.compile(r"^\s*QL\s+Receive\s*:\s*(?P<value>\S+)", re.IGNORECASE)
_INFO_RATE_RE = re.compile(
    r"^\s*ESMC\s+Information\s+rate\s*:\s*(?P<value>.+?)\s*$", re.IGNORECASE
)
_EXPIRY_RE = re.compile(r"^\s*ESMC\s+Expiry\s*:\s*(?P<value>.+?)\s*$", re.IGNORECASE)


def _split_interface_sections(output: str) -> list[tuple[str, list[str]]]:
    """Split raw output into per-interface sections.

    Returns:
        List of (raw_interface_name, lines) tuples.
    """
    sections: list[tuple[str, list[str]]] = []
    current_name: str | None = None
    current_lines: list[str] = []

    for line in output.splitlines():
        match = _INTERFACE_RE.match(line.strip())
        if match:
            if current_name is not None:
                sections.append((current_name, current_lines))
            current_name = match.group("interface")
            current_lines = []
            continue
        if current_name is not None:
            current_lines.append(line)

    if current_name is not None:
        sections.append((current_name, current_lines))

    return sections


def _parse_admin_config(lines: list[str]) -> EsmcAdminConfig:
    """Extract administrative configuration fields from section lines."""
    admin: EsmcAdminConfig = {}

    for line in lines:
        if match := _MODE_RE.match(line):
            admin["mode"] = match.group("value")
        elif match := _ESMC_TX_RE.match(line):
            admin["esmc_tx"] = match.group("value")
        elif match := _ESMC_RX_RE.match(line):
            admin["esmc_rx"] = match.group("value")
        elif (match := _QL_RX_RE.match(line)) and match["value"].upper() != "NA":
            admin["ql_rx_configured"] = match["value"]
        elif (match := _QL_TX_RE.match(line)) and match["value"].upper() != "NA":
            admin["ql_tx_configured"] = match["value"]
        elif (match := _QL_RE.match(line)) and present(match[2]):
            if match[1].upper() == "RX":
                admin["ql_rx"] = match[2]
            else:
                admin["ql_tx"] = match[2]

    return admin


def _parse_oper_status(lines: list[str]) -> EsmcOperStatus:
    """Extract operational status fields from section lines."""
    oper: EsmcOperStatus = {}

    for line in lines:
        if match := _PORT_STATUS_RE.match(line):
            oper["port_status"] = match.group("value")
        elif match := _QL_RECEIVE_RE.match(line):
            oper["ql_receive"] = match.group("value")
        elif (match := _QL_TRANSMIT_RE.match(line)) and present(match[1]):
            oper["ql_transmit"] = match[1]
        elif (match := _QL_OVERRIDE_RE.match(line)) and present(match[1]):
            oper["ql_rx_overrided"] = match[1]
        elif match := _INFO_RATE_RE.match(line):
            oper["esmc_information_rate"] = match.group("value")
        elif match := _EXPIRY_RE.match(line):
            oper["esmc_expiry"] = match.group("value")

    return oper


def _parse_interface_section(lines: list[str]) -> EsmcInterfaceEntry:
    """Parse a single interface section into an EsmcInterfaceEntry."""
    entry = EsmcInterfaceEntry()
    if admin := _parse_admin_config(lines):
        entry["admin"] = admin
    if oper := _parse_oper_status(lines):
        entry["oper"] = oper
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show esmc interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show esmc interface <interface>",
)
@register(OS.CISCO_IOSXE, "show esmc")
class ShowEsmcParser(BaseParser[ShowEsmcResult, "ShowEsmcResultWithNulls"]):
    """Parser for 'show esmc' command.

    Parses Ethernet Synchronization Messaging Channel (ESMC) status
    for each interface, including administrative configuration and
    operational status.

    Example output:
        Interface: GigabitEthernet0/0/0
        Administrative configurations:
          Mode: Synchronous
          ESMC TX: Enable
          ESMC RX : Enable
          QL RX configured : NA
          QL TX configured : NA
        Operational status:
          Port status: UP
          QL Receive: QL-SSU-B
          ESMC Information rate : 1 packet/second
          ESMC Expiry: 5 second
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowEsmcResult:
        """Parse 'show esmc' output.

        Args:
            output: Raw CLI output from 'show esmc' command.

        Returns:
            Parsed ESMC data keyed by canonical interface name.

        Raises:
            ValueError: If no interfaces are found in the output.
        """
        sections = _split_interface_sections(output)
        if not sections:
            msg = "No ESMC interface entries found in output"
            raise ValueError(msg)

        interfaces: dict[str, EsmcInterfaceEntry] = {}
        for raw_name, lines in sections:
            interface = canonical_interface_name(raw_name, os=OS.CISCO_IOSXE)
            interfaces[interface] = _parse_interface_section(lines)

        return ShowEsmcResult(interfaces=interfaces)
