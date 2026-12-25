"""Parser for 'show ip ssh pubkey server all' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ssh_pubkey_server_all import (
        ShowIpSshPubkeyServerAllResultWithNulls,
    )


ServerAddress = Annotated[str, SchemaDoc("SSH server address.")]
HostKeyType = Annotated[str, SchemaDoc("SSH host key type, such as ssh-rsa.")]


class ShowIpSshPubkeyServerAllResult(TypedDict):
    """Configured and learned public key fingerprints by address and key type."""

    configured: NotRequired[dict[ServerAddress, dict[HostKeyType, str]]]
    learned: NotRequired[dict[ServerAddress, dict[HostKeyType, str]]]


_LEARNED = r"Learned (?:TOFU Entries|SSH server public keys):"


def _entries(lines: Lines) -> dict[str, dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    while lines.next_line and not re.fullmatch(_LEARNED, lines.next_line):
        row = lines.expect(rf"({IPV4_ADDRESS})\s+(\S+)\s+([a-fA-F0-9]+)")
        keys = entries.setdefault(row[1], {})
        if row[2] in keys:
            raise ValueError(f"Duplicate SSH public key: {row[0]}")
        keys[row[2]] = row[3]
    return entries


@register(OS.CISCO_IOSXE, "show ip ssh pubkey server all")
class ShowIpSshPubkeyServerAllParser(
    BaseParser[
        ShowIpSshPubkeyServerAllResult, "ShowIpSshPubkeyServerAllResultWithNulls"
    ]
):
    """Parse 'show ip ssh pubkey server all' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSshPubkeyServerAllResult:
        """Keep configured and learned entries separate even for the same host."""
        lines = Lines(command_body(output, "show ip ssh pubkey server all"))
        result: ShowIpSshPubkeyServerAllResult = {}
        if lines.take(r"Configured (?:Entries|SSH server public keys):"):
            result["configured"] = _entries(lines)
        if lines.take(_LEARNED):
            result["learned"] = _entries(lines)
        lines.finish()
        if not any(result.values()):
            raise ValueError("No SSH public keys found")
        return result
