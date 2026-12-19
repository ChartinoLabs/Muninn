"""Base parser class for all Muninn parsers."""

import typing
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, ClassVar, Generic

from typing_extensions import TypeVar

from muninn.nulls import fill_nulls
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.os import OS


T_co = TypeVar("T_co", covariant=True)
Nulls_co = TypeVar("Nulls_co", covariant=True, default=dict[str, Any])


class BaseParser(ABC, Generic[T_co, Nulls_co]):
    """Abstract base class for all parsers.

    Subclasses must implement the `parse` classmethod to transform
    raw CLI output into structured data.

    The first type argument is the parser's ``TypedDict``. The optional second one is
    the type generated from it in ``muninn.nulls``, which ``parse_with_nulls`` returns.

    Attributes:
        os: Operating system of the parser's primary registration. A parser
            can register for several OSes by stacking ``@register``; this
            holds the first one applied (the decorator closest to the class).
            The runtime registry resolves the parser for all of them.
        command: The command of the parser's primary registration.
        tags: Descriptive tags for categorizing the parser (e.g., "routing", "ospf").
    """

    os: ClassVar["OS"]
    command: ClassVar[str]
    tags: ClassVar[frozenset[ParserTag]] = frozenset()

    @classmethod
    @abstractmethod
    def parse(cls, output: str) -> T_co:
        """Parse CLI output into structured data.

        Args:
            output: Raw CLI output string.

        Returns:
            Parsed structured data as a dictionary.
        """
        ...

    @classmethod
    def parse_without_nulls(cls, output: str) -> T_co:
        """Do the same as ``parse``, for code that wants to be explicit."""
        return cls.parse(output)

    @classmethod
    def parse_with_nulls(cls, output: str) -> Nulls_co:
        """Parse CLI output, with fields the device did not report set to ``None``.

        Entries such as interfaces or neighbors appear only if the device reported
        them. A parser whose ``parse`` does not declare a ``TypedDict`` has no known
        fields, so its result is returned as is.

        Args:
            output: Raw CLI output string.

        Returns:
            The result of ``parse`` with every field of its schema present.
        """
        return fill_nulls(cls.parse(output), cls.result_schema())

    @classmethod
    def result_schema(cls) -> Any:  # noqa: ANN401
        """Return the type that ``parse`` declares, None if it declares none."""
        return typing.get_type_hints(cls.parse).get("return")
