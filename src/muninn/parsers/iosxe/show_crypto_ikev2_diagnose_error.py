"""Parse the IOS-XE IKEv2 exit path table."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_ikev2_diagnose_error import (
        ShowCryptoIkev2DiagnoseErrorResultWithNulls,
    )

ErrorNumber = Annotated[str, SchemaDoc("Number printed in parentheses after Error.")]


class ExitPathError(TypedDict):
    """Error message and its unwrapped traceback."""

    message: str
    traceback: NotRequired[str]


class ShowCryptoIkev2DiagnoseErrorResult(TypedDict):
    """Exit path table status, counters, and recorded errors."""

    status: NotRequired[str]
    current_entry: NotRequired[int]
    deleted: NotRequired[int]
    max_allow: NotRequired[int]
    errors: dict[ErrorNumber, ExitPathError]


_HEADER = (
    rf"Exit Path Table - status:\s*([^,]+), current entry {NUMBER}, "
    rf"deleted {NUMBER}, max allow {NUMBER}"
)
_HEX = r"[\da-fA-F]+"
_FRAMES = rf"(?:\s+:{_HEX}\+{_HEX})+"


def _traceback(first: str, lines: Lines) -> str:
    """A line break can split a frame or fall between two frames."""
    text = first
    while part := lines.take(r"[\da-fA-F+:\s]+"):
        if part[0].startswith(":"):
            text += " "
        text += part[0]
    match = re.fullmatch(rf"-Traceback=\s*(\d+#{_HEX}{_FRAMES})", text)
    if not match:
        raise ValueError(f"Invalid IKEv2 traceback: {text}")
    return match[1]


@register(OS.CISCO_IOSXE, "show crypto ikev2 diagnose error")
class ShowCryptoIkev2DiagnoseErrorParser(
    BaseParser[
        ShowCryptoIkev2DiagnoseErrorResult,
        "ShowCryptoIkev2DiagnoseErrorResultWithNulls",
    ]
):
    """Read IKEv2 diagnostics even when recording is disabled."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIkev2DiagnoseErrorResult:
        """Join offsets split across physical lines without adding a space."""
        lines = Lines(output, cls.command)
        header = lines.expect(_HEADER)
        result = ShowCryptoIkev2DiagnoseErrorResult(errors={})
        if is_reported(header[1]):
            result["status"] = header[1]
        if header[2]:
            result["current_entry"] = int(header[2])
        if header[3]:
            result["deleted"] = int(header[3])
        if header[4]:
            result["max_allow"] = int(header[4])

        while lines.rows:
            row = lines.expect(r"Error\((\d+)\):\s*(.+)")
            if row[1] in result["errors"]:
                raise ValueError(f"Duplicate IKEv2 error: {row[0]}")
            error = ExitPathError(message=row[2])
            if trace := lines.take(r"-Traceback=.*"):
                error["traceback"] = _traceback(trace[0], lines)
            result["errors"][row[1]] = error
        return result
