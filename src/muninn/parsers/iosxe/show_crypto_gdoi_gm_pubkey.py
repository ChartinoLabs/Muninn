"""GDOI public key origins, without the public keys themselves."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_gdoi_gm_pubkey import GroupKeysResultWithNulls

GroupName = Annotated[str, SchemaDoc("GDOI group name.")]


class KeyOrigins(TypedDict):
    """Servers supplying keys to this group."""

    key_servers: list[str]


class GroupKeysResult(TypedDict):
    """Origins by GDOI group."""

    groups: dict[GroupName, KeyOrigins]


@register(OS.CISCO_IOSXE, "show crypto gdoi gm pubkey")
class ShowCryptoGdoiGmPubkeyParser(
    BaseParser[GroupKeysResult, "GroupKeysResultWithNulls"]
):
    """Collect the distinct sources for each group, ignoring key data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> GroupKeysResult:
        """Track the group heading across key server records."""
        groups: dict[str, KeyOrigins] = {}
        name = ""
        for raw in output.splitlines():
            if group := re.fullmatch(r"GDOI Group:\s*(\S+)", raw.strip()):
                name = group[1]
            elif name and (
                server := re.fullmatch(r"KS IP Address:\s*(\S+)", raw.strip())
            ):
                servers = groups.setdefault(name, {"key_servers": []})["key_servers"]
                if server[1] not in servers:
                    servers.append(server[1])
        if not groups:
            raise ValueError("Missing GDOI key origins")
        return {"groups": groups}
