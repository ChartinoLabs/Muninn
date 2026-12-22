"""Muninn: A standalone CLI output parser library for network devices."""

from muninn._version import __version__, __version_tuple__
from muninn.config import Configuration, ExecutionMode
from muninn.exceptions import (
    CommandRejectedError,
    EmptyOutputError,
    FeatureNotEnabledError,
    MuninnError,
    ParseError,
    ParserAmbiguityError,
    ParserNotFoundError,
)
from muninn.os import OS, OperatingSystem, resolve_os
from muninn.parser import BaseParser
from muninn.registry import ParserInfo, RuntimeRegistry, register
from muninn.runtime import Muninn
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

__all__ = [
    "__version__",
    "__version_tuple__",
    "BaseParser",
    "CommandRejectedError",
    "Configuration",
    "EmptyOutputError",
    "ExecutionMode",
    "FeatureNotEnabledError",
    "MuninnError",
    "Muninn",
    "OS",
    "OperatingSystem",
    "ParseError",
    "ParserAmbiguityError",
    "ParserInfo",
    "ParserNotFoundError",
    "ParserTag",
    "RuntimeRegistry",
    "SchemaDoc",
    "register",
    "resolve_os",
]
