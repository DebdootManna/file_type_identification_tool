"""
File Type Identification Tool - Advanced file analysis for cybersecurity and forensics.

This package provides comprehensive file type identification capabilities including:
- Magic byte signature detection
- Statistical and entropy analysis
- Heuristic pattern matching
- Deep structural parsing
- Security and forensics analysis
- Machine learning classification
- YARA rule integration

Main Components:
- core: Core analysis engine and configuration
- analyzers: Individual analysis modules
- parsers: Format-specific parsers
- security: Security and threat analysis
- output: Result formatting and reporting
"""

__version__ = "1.0.0"
__author__ = "File Analysis Team"
__description__ = (
    "Advanced file type identification tool for cybersecurity and digital forensics"
)

# Import main classes for convenience
from .analyzers.base import AnalysisLevel, AnalysisResult
from .core.analyzer import AnalysisEngine
from .core.config import Config, get_config
from .output.formatter import OutputFormatter

__all__ = [
    "AnalysisEngine",
    "Config",
    "get_config",
    "AnalysisLevel",
    "AnalysisResult",
    "OutputFormatter",
]
