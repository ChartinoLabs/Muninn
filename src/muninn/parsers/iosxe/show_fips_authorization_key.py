"""Parse IOS-XE FIPS authorization key output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, counter_value, is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fips_authorization_key import (
        ShowFipsAuthorizationKeyResultWithNulls,
    )


class ShowFipsAuthorizationKeyResult(TypedDict):
    """Stored FIPS key and the length printed in parentheses."""

    key_length: NotRequired[int]
    stored_key: NotRequired[str]


@register(OS.CISCO_IOSXE, "show fips authorization-key")
class ShowFipsAuthorizationKeyParser(
    BaseParser[
        ShowFipsAuthorizationKeyResult, "ShowFipsAuthorizationKeyResultWithNulls"
    ]
):
    """Parse the stored FIPS authorization key."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFipsAuthorizationKeyResult:
        """Keep the stored key as text, including any leading zeros."""
        lines = system_lines(output, "show fips authorization-key")
        row = "\n".join(lines)
        match = re.fullmatch(rf"FIPS: Stored key \(({CELL})\)\s*:\s*({CELL})", row)
        if not match:
            raise ValueError(f"Invalid FIPS key output: {row}")
        result = ShowFipsAuthorizationKeyResult()
        if (size := counter_value(match[1], row)) is not None:
            result["key_length"] = size
        if not is_placeholder(match[2]):
            result["stored_key"] = match[2]
        return result
