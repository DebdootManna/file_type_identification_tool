"""
Parsers module for the File Type Identification Tool.

This module contains specialized parsers for different file formats that can
extract detailed structural information, metadata, and format-specific details
for deeper analysis.
"""

from .base import BaseParser, ParsingError, ParsingResult

__all__ = [
    "BaseParser",
    "ParsingError",
    "ParsingResult",
]
