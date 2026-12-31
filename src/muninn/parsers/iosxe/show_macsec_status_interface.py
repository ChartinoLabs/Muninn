"""Parser for 'show macsec status interface <interface>' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macsec_status_interface import (
        ShowMacsecStatusInterfaceResultWithNulls,
    )


class TransmitSA(TypedDict):
    """Schema for MACsec Transmit SA details."""

    next_pn: NotRequired[int]
    delay_protect_an: NotRequired[int]
    delay_protect_next_pn: NotRequired[int]


class TransmitSC(TypedDict):
    """Schema for MACsec Transmit SC details."""

    sci: NotRequired[str]
    transmitting: NotRequired[bool]
    transmit_sa: NotRequired[TransmitSA]


class ReceiveSA(TypedDict):
    """Schema for MACsec Receive SA details."""

    next_pn: NotRequired[int]
    an: NotRequired[list[int]]
    delay_protect_an: NotRequired[int]
    delay_protect_lpn: NotRequired[int]


class ReceiveSC(TypedDict):
    """Schema for MACsec Receive SC details."""

    sci: NotRequired[str]
    receiving: NotRequired[bool]
    receive_sa: NotRequired[ReceiveSA]


class ShowMacsecStatusInterfaceResult(TypedDict):
    """Schema for 'show macsec status interface' parsed output."""

    ciphers_supported: NotRequired[list[str]]
    cipher: NotRequired[str]
    confidentiality_offset: NotRequired[int]
    replay_window: NotRequired[int]
    delay_protect_enable: NotRequired[bool]
    access_control: NotRequired[str]
    dot1q_in_clear: NotRequired[str]
    include_sci: NotRequired[bool]
    transmit_sc: NotRequired[TransmitSC]
    receive_sc: NotRequired[ReceiveSC]


_KV_PATTERN = re.compile(r"^\s*(?P<key>[^:]+):\s+(?P<value>.+)$")

_SECTION_TRANSMIT_SC = re.compile(r"^\s*Transmit\s+SC\s*:", re.I)
_SECTION_TRANSMIT_SA = re.compile(r"^\s*Transmit\s+SA\s*:", re.I)
_SECTION_RECEIVE_SC = re.compile(r"^\s*Receive\s+SC\s*:", re.I)
_SECTION_RECEIVE_SA = re.compile(r"^\s*Receive\s+SA\s*:", re.I)
_SECTION_CAPABILITIES = re.compile(r"^\s*Capabilities\s*:", re.I)


def _parse_bool(value: str) -> bool | None:
    """Parse a boolean value from CLI output."""
    token = value.strip().lower()
    if token in {"true", "yes", "enabled"}:
        return True
    if token in {"false", "no", "disabled", "not set", "0", "off"}:
        return False
    return None


def _detect_section(line: str) -> str | None:
    """Detect which section a line starts."""
    if _SECTION_TRANSMIT_SA.match(line):
        return "transmit_sa"
    if _SECTION_TRANSMIT_SC.match(line):
        return "transmit_sc"
    if _SECTION_RECEIVE_SA.match(line):
        return "receive_sa"
    if _SECTION_RECEIVE_SC.match(line):
        return "receive_sc"
    if _SECTION_CAPABILITIES.match(line):
        return "capabilities"
    return None


def _parse_delay_protect_tx(value: str) -> tuple[str, int | None]:
    """Parse 'Delay Protect AN/nextPN: NA/0' into (an, next_pn)."""
    parts = value.split("/", 1)
    an = parts[0].strip()
    next_pn = int(parts[1].strip()) if len(parts) > 1 else None
    return an, next_pn


def _parse_delay_protect_rx(value: str) -> tuple[int, int | None]:
    """Parse 'Delay Protect AN/LPN: 0/0' into (an, lpn)."""
    parts = value.split("/", 1)
    an = int(parts[0].strip())
    lpn = int(parts[1].strip()) if len(parts) > 1 else None
    return an, lpn


class _CapabilitiesState:
    """Mutable state for capabilities section parsing."""

    def __init__(self) -> None:
        self.ciphers_supported: list[str] = []
        self.cipher: str | None = None
        self.confidentiality_offset: int | None = None
        self.replay_window: int | None = None
        self.delay_protect_enable: bool | None = None
        self.access_control: str | None = None
        self.dot1q_in_clear: str | None = None
        self.include_sci: bool | None = None
        self.collecting_ciphers: bool = False

    def handle_kv(self, key_lower: str, value: str) -> None:
        """Handle a key-value pair in the capabilities section."""
        if "ciphers supported" in key_lower:
            self.ciphers_supported = value.split()
            self.collecting_ciphers = True
        elif key_lower == "cipher":
            self.cipher = value
            self.collecting_ciphers = False
        elif "confidentiality offset" in key_lower:
            self.confidentiality_offset = int(value)
            self.collecting_ciphers = False
        elif "replay window" in key_lower:
            self.replay_window = int(value)
            self.collecting_ciphers = False
        elif "delay protect enable" in key_lower:
            self.delay_protect_enable = _parse_bool(value)
            self.collecting_ciphers = False
        elif "access control" in key_lower:
            self.access_control = value
            self.collecting_ciphers = False
        elif "dot1q in clear" in key_lower:
            self.dot1q_in_clear = value
            self.collecting_ciphers = False
        elif "include-sci" in key_lower or "include_sci" in key_lower:
            self.include_sci = _parse_bool(value)
            self.collecting_ciphers = False

    def handle_continuation(self, line: str) -> None:
        """Handle a cipher continuation line (no colon)."""
        stripped = line.strip()
        if stripped and ":" not in stripped:
            self.ciphers_supported.extend(stripped.split())


class _TransmitState:
    """Mutable state for transmit SC/SA section parsing."""

    def __init__(self) -> None:
        self.sci: str | None = None
        self.transmitting: bool | None = None
        self.next_pn: int | None = None
        self.delay_an: str | None = None
        self.delay_next_pn: int | None = None

    def handle_sc_kv(self, key_lower: str, value: str) -> None:
        """Handle a key-value pair in the transmit SC section."""
        if key_lower == "sci":
            self.sci = value
        elif "transmitting" in key_lower:
            self.transmitting = _parse_bool(value)

    def handle_sa_kv(self, key_lower: str, value: str) -> None:
        """Handle a key-value pair in the transmit SA section."""
        if "next pn" in key_lower:
            self.next_pn = int(value)
        elif "delay protect" in key_lower:
            self.delay_an, self.delay_next_pn = _parse_delay_protect_tx(value)

    def build_sa(self) -> TransmitSA:
        """Build the TransmitSA TypedDict."""
        sa: TransmitSA = {}
        if self.next_pn is not None:
            sa["next_pn"] = self.next_pn
        if self.delay_an is not None and self.delay_an.upper() != "NA":
            try:
                sa["delay_protect_an"] = int(self.delay_an)
            except ValueError:
                return sa
            if self.delay_next_pn is not None:
                sa["delay_protect_next_pn"] = self.delay_next_pn
        return sa


class _ReceiveState:
    """Mutable state for receive SC/SA section parsing."""

    def __init__(self) -> None:
        self.sci: str | None = None
        self.receiving: bool | None = None
        self.next_pn: int | None = None
        self.an: list[int] = []
        self.delay_an: int | None = None
        self.delay_lpn: int | None = None

    def handle_sc_kv(self, key_lower: str, value: str) -> None:
        """Handle a key-value pair in the receive SC section."""
        if key_lower == "sci":
            self.sci = value
        elif "receiving" in key_lower:
            self.receiving = _parse_bool(value)

    def handle_sa_kv(self, key_lower: str, value: str) -> None:
        """Handle a key-value pair in the receive SA section."""
        if "next pn" in key_lower:
            self.next_pn = int(value)
        elif key_lower == "an":
            self.an = [int(number) for number in value.split()]
        elif "delay protect" in key_lower:
            self.delay_an, self.delay_lpn = _parse_delay_protect_rx(value)

    def build_sa(self) -> ReceiveSA:
        """Build the ReceiveSA TypedDict."""
        sa: ReceiveSA = {}
        if self.next_pn is not None:
            sa["next_pn"] = self.next_pn
        if self.an:
            sa["an"] = self.an
        if self.delay_an is not None:
            sa["delay_protect_an"] = self.delay_an
        if self.delay_lpn is not None:
            sa["delay_protect_lpn"] = self.delay_lpn
        return sa


def _dispatch_kv(
    section: str | None,
    key_lower: str,
    value: str,
    caps: _CapabilitiesState,
    tx: _TransmitState,
    rx: _ReceiveState,
) -> None:
    """Route a key-value pair to the appropriate section handler."""
    if section == "capabilities":
        caps.handle_kv(key_lower, value)
    elif section == "transmit_sc":
        tx.handle_sc_kv(key_lower, value)
    elif section == "transmit_sa":
        tx.handle_sa_kv(key_lower, value)
    elif section == "receive_sc":
        rx.handle_sc_kv(key_lower, value)
    elif section == "receive_sa":
        rx.handle_sa_kv(key_lower, value)


def _add_channels(
    result: ShowMacsecStatusInterfaceResult,
    tx: _TransmitState,
    rx: _ReceiveState,
) -> None:
    """Add reported secure channels and their association fields."""
    channel: TransmitSC = {}
    if tx.sci:
        channel["sci"] = tx.sci
    if tx.transmitting is not None:
        channel["transmitting"] = tx.transmitting
    if transmit_sa := tx.build_sa():
        channel["transmit_sa"] = transmit_sa
    if channel:
        result["transmit_sc"] = channel

    peer: ReceiveSC = {}
    if rx.sci:
        peer["sci"] = rx.sci
    if rx.receiving is not None:
        peer["receiving"] = rx.receiving
    if receive_sa := rx.build_sa():
        peer["receive_sa"] = receive_sa
    if peer:
        result["receive_sc"] = peer


def _build_result(
    caps: _CapabilitiesState,
    tx: _TransmitState,
    rx: _ReceiveState,
) -> ShowMacsecStatusInterfaceResult:
    """Assemble the final result TypedDict from parsed state."""
    result: ShowMacsecStatusInterfaceResult = {}
    if caps.ciphers_supported:
        result["ciphers_supported"] = caps.ciphers_supported
    if caps.cipher:
        result["cipher"] = caps.cipher
    if caps.access_control:
        result["access_control"] = caps.access_control
    _add_channels(result, tx, rx)
    if caps.confidentiality_offset is not None:
        result["confidentiality_offset"] = caps.confidentiality_offset
    if caps.replay_window is not None:
        result["replay_window"] = caps.replay_window
    if caps.delay_protect_enable is not None:
        result["delay_protect_enable"] = caps.delay_protect_enable
    if caps.include_sci is not None:
        result["include_sci"] = caps.include_sci
    if caps.dot1q_in_clear is not None:
        result["dot1q_in_clear"] = caps.dot1q_in_clear

    return result


@register(OS.CISCO_IOSXE, r"show macsec status interface (?P<interface>\S+)")
class ShowMacsecStatusInterfaceParser(
    BaseParser[
        "ShowMacsecStatusInterfaceResult", "ShowMacsecStatusInterfaceResultWithNulls"
    ],
):
    """Parser for 'show macsec status interface <interface>' on IOS-XE.

    Parses the MACsec status output for a specific interface, including
    capabilities, cipher configuration, transmit/receive secure channels
    and secure associations.

    Example output::

        Capabilities:
          Ciphers Supported:        GCM-AES-128 GCM-AES-256 GCM-AES-XPN-128
        GCM-AES-XPN-256
          Cipher:                   GCM-AES-256
          Confidentiality Offset:   0
          Replay Window:            1024
          Delay Protect Enable:     FALSE
          Access Control:           should-secure
          Dot1q In Clear:           1 Tag(s)
          Include-SCI:              TRUE

         Transmit SC:
          SCI:                      08F3FBE6D6840021
          Transmitting:             TRUE
         Transmit SA:
          Next PN:                  1215593
          Delay Protect AN/nextPN:  NA/0

         Receive SC:
          SCI:                      348818CEC4F80082
          Receiving:                TRUE
         Receive SA:
          Next PN:                  1091275
          AN:                       0
          Delay Protect AN/LPN:     0/0
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.MACSEC,
            ParserTag.SECURITY,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecStatusInterfaceResult:
        """Parse 'show macsec status interface' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed MACsec interface status data.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        caps = _CapabilitiesState()
        tx = _TransmitState()
        rx = _ReceiveState()
        section: str | None = None

        for line in output.splitlines():
            new_section = _detect_section(line)
            if new_section is not None:
                section = new_section
                caps.collecting_ciphers = False
                continue

            kv_match = _KV_PATTERN.match(line)
            if kv_match:
                key_lower = kv_match.group("key").strip().lower()
                value = kv_match.group("value").strip()
                _dispatch_kv(section, key_lower, value, caps, tx, rx)
            elif caps.collecting_ciphers and section == "capabilities":
                caps.handle_continuation(line)

        if not caps.cipher and not tx.sci and not rx.sci:
            msg = "No MACsec status data found in output"
            raise ValueError(msg)

        return _build_result(caps, tx, rx)
