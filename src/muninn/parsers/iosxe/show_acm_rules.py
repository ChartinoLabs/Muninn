"""Parse IOS-XE 'show acm rules' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_acm_rules import AcmRulesResultWithNulls

Mode = Annotated[str, SchemaDoc("Configuration mode matched by the rule.")]
Command = Annotated[str, SchemaDoc("Command matched in this mode.")]


class AcmRule(TypedDict, total=False):
    """Action to take for a matching command."""

    action: str


class AcmRulesResult(TypedDict):
    """ACM rules by mode and command."""

    rules: dict[Mode, dict[Command, AcmRule]]


@register(OS.CISCO_IOSXE, "show acm rules")
class ShowAcmRulesParser(BaseParser[AcmRulesResult, "AcmRulesResultWithNulls"]):
    """Parse ACM match and action pairs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> AcmRulesResult:
        """Keep the full matched command, including any arguments."""
        lines = Lines(output, cls.command)
        rules: dict[str, dict[str, AcmRule]] = {}
        while lines.rows:
            match = lines.expect(r"match mode (\S+) command (.+)")
            action = lines.expect(r"action (.+)")[1]
            rule: AcmRule = {}
            if not is_placeholder(action):
                rule["action"] = action
            add(rules.setdefault(match[1], {}), match[2], rule, match[0])
        return {"rules": rules}
