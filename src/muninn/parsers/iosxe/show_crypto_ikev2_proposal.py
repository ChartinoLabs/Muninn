"""Parse IOS-XE 'show crypto ikev2 proposal' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_proposal import (
        ShowCryptoIkev2ProposalResultWithNulls,
    )


ProposalName = Annotated[str, SchemaDoc("IKEv2 proposal name.")]


class Proposal(TypedDict):
    """Algorithms in the preference order printed for a proposal."""

    encryption: NotRequired[list[str]]
    integrity: NotRequired[list[str]]
    prf: NotRequired[list[str]]
    dh_groups: NotRequired[list[str]]
    pqc_key_exchange: NotRequired[str]


class ShowCryptoIkev2ProposalResult(TypedDict):
    """IKEv2 proposals by name."""

    proposals: dict[ProposalName, Proposal]


_GROUP = rf"(\S+)/Group\s+({NUMBER})"


def _groups(lines: Lines, value: str, row: str) -> list[str]:
    while continuation := lines.take(rf"{_GROUP}(?:\s+{_GROUP})*"):
        value += " " + continuation[0]
    groups = []
    for group in re.split(r"\s+(?=\S+/Group\s)", value):
        match = re.fullmatch(_GROUP, group)
        if not match:
            raise ValueError(f"Malformed DH group: {row}")
        groups.append(group if match[2].isdecimal() else match[1])
    return groups


def _proposal(lines: Lines) -> Proposal:
    entry = Proposal()
    if value := lines.value(r"Encryption\s*:\s*(.+)"):
        entry["encryption"] = value.split()
    if value := lines.value(r"Integrity\s*:\s*(.+)"):
        entry["integrity"] = value.split()
    if value := lines.value(r"PRF\s*:\s*(.+)"):
        entry["prf"] = value.split()
    row = lines.next_line
    if value := lines.value(r"DH Group\s*:\s*(.+)"):
        entry["dh_groups"] = _groups(lines, value, row)
    if value := lines.value(r"PQC Key Exchange\s*:\s*(.+)"):
        entry["pqc_key_exchange"] = value
    if not entry:
        raise ValueError(f"Expected IKEv2 proposal settings: {lines.next_line}")
    return entry


@register(OS.CISCO_IOSXE, "show crypto ikev2 proposal")
class ShowCryptoIkev2ProposalParser(
    BaseParser[ShowCryptoIkev2ProposalResult, "ShowCryptoIkev2ProposalResultWithNulls"]
):
    """Parse IKEv2 proposal settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2ProposalResult:
        """Read default and named proposals."""
        lines = Lines(command_body(output, cls.command))
        proposals: dict[str, Proposal] = {}
        while lines.rows:
            header = lines.expect(r"IKEv2 proposal\s*:\s*(\S+)")
            if header[1] in proposals:
                raise ValueError(f"Duplicate IKEv2 proposal: {header[0]}")
            proposals[header[1]] = _proposal(lines)
        return ShowCryptoIkev2ProposalResult(proposals=proposals)
