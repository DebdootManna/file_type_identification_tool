"""
Output module for the File Type Identification Tool.

This module contains output formatting and reporting components that handle
the presentation of analysis results in various formats including text,
JSON, XML, YAML, and CSV with support for colored output and structured
reporting.
"""

from .formatter import OutputFormatter

__all__ = [
    "OutputFormatter",
]
