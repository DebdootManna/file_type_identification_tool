"""
Security module for the File Type Identification Tool.

This module contains security-focused analysis components including obfuscation
detection, packer identification, threat intelligence integration, and YARA
rule processing capabilities.
"""

from .base import SecurityAnalyzer, SecurityResult, ThreatLevel
from .obfuscation import ObfuscationDetector
from .yara_engine import YaraEngine

__all__ = [
    "SecurityAnalyzer",
    "SecurityResult",
    "ThreatLevel",
    "ObfuscationDetector",
    "YaraEngine",
]
