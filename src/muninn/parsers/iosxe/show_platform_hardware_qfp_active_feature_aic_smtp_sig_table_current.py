"""Parse IOS-XE QFP current AIC SMTP signatures."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_aic_smtp_sig_table_current import (  # noqa: E501
        QfpAicSmtpSigTableCurrentResultWithNulls,
    )


SignatureId = Annotated[str, SchemaDoc("AIC signature ID.")]


class Signature(TypedDict):
    """An SMTP signature, including any line breaks in its pattern."""

    pattern: NotRequired[str]


class QfpAicSmtpSigTableCurrentResult(TypedDict):
    """Signature patterns keyed by signature ID."""

    protocol: str
    signatures: dict[SignatureId, Signature]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature aic smtp sig-table current",
)
class QfpAicSmtpSigTableCurrentParser(
    BaseParser[
        QfpAicSmtpSigTableCurrentResult, "QfpAicSmtpSigTableCurrentResultWithNulls"
    ]
):
    """Parse current AIC SMTP signatures."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAicSmtpSigTableCurrentResult:
        """Read current AIC SMTP signatures from CLI output."""
        lines = Lines(output, cls.command)
        protocol = lines.expect(r"AIC (\S+) current sig table")[1]
        signatures: dict[str, Signature] = {}
        while lines.rows:
            row = lines.expect(r"Sig id:\s*(\d+)")
            pattern = lines.expect(r"Sig pattern:\s*(.+)")[1]
            # The character class in the EHLO pattern includes a literal newline.
            if pattern.endswith("["):
                pattern += "\n" + lines.expect(r"\]")[0]
            entry = Signature()
            if has_value(pattern):
                entry["pattern"] = pattern
            add(signatures, row[1], entry, row[0])
        if not signatures:
            raise ValueError("Missing AIC signatures")
        return {"protocol": protocol, "signatures": signatures}
