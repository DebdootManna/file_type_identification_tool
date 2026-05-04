"""
Base security analyzer classes for the File Type Identification Tool.

This module provides the abstract base classes and common interfaces for
implementing security-focused analysis components including threat detection,
obfuscation analysis, and malware identification capabilities.
"""

import logging
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union

from ..analyzers.base import AnalysisLevel, AnalysisResult, BaseAnalyzer, ConfidenceLevel


class ThreatLevel(Enum):
    """Threat severity levels."""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class ThreatCategory(Enum):
    """Categories of security threats."""

    MALWARE = "malware"
    SUSPICIOUS = "suspicious"
    OBFUSCATED = "obfuscated"
    PACKED = "packed"
    ENCRYPTED = "encrypted"
    STEGANOGRAPHY = "steganography"
    EXPLOIT = "exploit"
    BACKDOOR = "backdoor"
    ROOTKIT = "rootkit"
    TROJAN = "trojan"
    VIRUS = "virus"
    WORM = "worm"
    RANSOMWARE = "ransomware"
    ADWARE = "adware"
    SPYWARE = "spyware"


class SecurityIndicator:
    """Security indicator with threat information."""

    def __init__(
        self,
        name: str,
        category: ThreatCategory,
        level: ThreatLevel,
        confidence: float,
        description: str = "",
        details: Dict[str, Any] = None,
    ):
        """
        Initialize security indicator.

        Args:
            name: Indicator name
            category: Threat category
            level: Threat severity level
            confidence: Detection confidence (0.0-1.0)
            description: Human-readable description
            details: Additional details dictionary
        """
        self.name = name
        self.category = category
        self.level = level
        self.confidence = confidence
        self.description = description
        self.details = details or {}

    def __str__(self):
        return f"{self.name} ({self.level.name}, {self.confidence:.1%})"

    def __repr__(self):
        return f"<SecurityIndicator: {self.name} - {self.level.name}>"

    def to_dict(self) -> Dict[str, Any]:
        """Convert indicator to dictionary."""
        return {
            "name": self.name,
            "indicator": self.name,  # Compatibility with OutputFormatter
            "category": self.category.value,
            "level": self.level.value,
            "level_name": self.level.name,
            "confidence": self.confidence,
            "description": self.description,
            "details": self.details,
        }


class SecurityResult(AnalysisResult):
    """Container for security analysis results."""

    def __init__(self, analyzer_name: str):
        """
        Initialize security result.

        Args:
            analyzer_name: Name of the security analyzer
        """
        super().__init__(analyzer_name)
        self.indicators = []
        self.overall_threat_level = ThreatLevel.NONE
        self.risk_score = 0.0
        self.metadata = {}
        self.warnings = []
        self.errors = []
        self.raw_data = {}

    def add_indicator(self, indicator: SecurityIndicator):
        """Add a security indicator."""
        self.indicators.append(indicator)
        self._update_threat_level()

    def add_threat(
        self,
        name: str,
        category: ThreatCategory,
        level: ThreatLevel,
        confidence: float,
        description: str = "",
        details: Dict[str, Any] = None,
    ):
        """Add a threat indicator."""
        indicator = SecurityIndicator(
            name, category, level, confidence, description, details
        )
        self.add_indicator(indicator)

    def add_warning(self, warning: str):
        """Add a warning message."""
        self.warnings.append(warning)

    def add_error(self, error: str):
        """Add an error message."""
        self.errors.append(error)

    def _update_threat_level(self):
        """Update overall threat level based on indicators."""
        if not self.indicators:
            self.overall_threat_level = ThreatLevel.NONE
            self.risk_score = 0.0
            return

        # Calculate weighted risk score
        total_score = 0.0
        total_weight = 0.0

        for indicator in self.indicators:
            weight = indicator.confidence
            score = indicator.level.value * weight
            total_score += score
            total_weight += weight

        if total_weight > 0:
            self.risk_score = total_score / total_weight
        else:
            self.risk_score = 0.0

        # Determine overall threat level
        if self.risk_score >= 3.5:
            self.overall_threat_level = ThreatLevel.CRITICAL
        elif self.risk_score >= 2.5:
            self.overall_threat_level = ThreatLevel.HIGH
        elif self.risk_score >= 1.5:
            self.overall_threat_level = ThreatLevel.MEDIUM
        elif self.risk_score >= 0.5:
            self.overall_threat_level = ThreatLevel.LOW
        else:
            self.overall_threat_level = ThreatLevel.NONE

    def get_indicators_by_category(
        self, category: ThreatCategory
    ) -> List[SecurityIndicator]:
        """Get indicators by threat category."""
        return [ind for ind in self.indicators if ind.category == category]

    def get_indicators_by_level(self, level: ThreatLevel) -> List[SecurityIndicator]:
        """Get indicators by threat level."""
        return [ind for ind in self.indicators if ind.level == level]

    def get_high_confidence_indicators(
        self, threshold: float = 0.7
    ) -> List[SecurityIndicator]:
        """Get indicators above confidence threshold."""
        return [ind for ind in self.indicators if ind.confidence >= threshold]

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "analyzer": self.analyzer_name,
            "overall_threat_level": self.overall_threat_level.value,
            "threat_level_name": self.overall_threat_level.name,
            "risk_score": self.risk_score,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "metadata": self.metadata,
            "warnings": self.warnings,
            "errors": self.errors,
            "raw_data": self.raw_data if self.raw_data else None,
        }


class SecurityAnalyzer(BaseAnalyzer):
    """Abstract base class for security analyzers."""

    def __init__(self, name: str, description: str = "", priority: int = 50):
        """
        Initialize security analyzer.

        Args:
            name: Analyzer name
            description: Description of analyzer functionality
            priority: Execution priority (higher = runs first)
        """
        super().__init__(name, description, priority)
        self.enabled = True

        # Threat intelligence database
        self.threat_patterns = {}
        self.known_malware_signatures = {}
        self.suspicious_patterns = []

        # Signature and heuristic data
        self.binary_signatures = {}
        self.string_signatures = {}
        self.heuristic_rules = []

    def __str__(self):
        return f"{self.name} ({self.description})"

    def __repr__(self):
        return f"<{self.__class__.__name__}: {self.name}>"

    @abstractmethod
    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if this analyzer can process the given file.

        Args:
            file_data: Raw file data
            file_path: Optional file path

        Returns:
            True if analyzer can process this file
        """
        pass

    @abstractmethod
    def analyze(
        self,
        file_data: bytes,
        file_path: str = None,
        analysis_level: AnalysisLevel = AnalysisLevel.STANDARD,
        **kwargs,
    ) -> SecurityResult:
        """
        Perform security analysis on file data.

        Args:
            file_data: Raw file data
            file_path: Optional detected file path
            analysis_level: Analysis level
            **kwargs: Additional analysis parameters

        Returns:
            SecurityResult containing threat analysis
        """
        pass

    def add_binary_signature(
        self,
        signature: str,
        name: str,
        category: ThreatCategory,
        level: ThreatLevel,
        offset: int = None,
    ):
        """Add binary signature for detection."""
        self.binary_signatures[signature] = {
            "name": name,
            "category": category,
            "level": level,
            "offset": offset,
        }

    def add_string_signature(
        self,
        pattern: str,
        name: str,
        category: ThreatCategory,
        level: ThreatLevel,
        case_sensitive: bool = False,
    ):
        """Add string pattern signature."""
        self.string_signatures[pattern] = {
            "name": name,
            "category": category,
            "level": level,
            "case_sensitive": case_sensitive,
        }

    def add_heuristic_rule(
        self,
        name: str,
        condition_func: callable,
        category: ThreatCategory,
        level: ThreatLevel,
        description: str = "",
    ):
        """Add heuristic rule."""
        self.heuristic_rules.append(
            {
                "name": name,
                "condition": condition_func,
                "category": category,
                "level": level,
                "description": description,
            }
        )

    def scan_binary_signatures(self, data: bytes) -> List[SecurityIndicator]:
        """Scan for binary signatures in data."""
        indicators = []
        for signature, info in self.binary_signatures.items():
            try:
                sig_bytes = bytes.fromhex(signature.replace(" ", ""))
                offset = info.get("offset")
                if offset is not None:
                    if (
                        offset + len(sig_bytes) <= len(data)
                        and data[offset : offset + len(sig_bytes)] == sig_bytes
                    ):
                        indicators.append(
                            SecurityIndicator(
                                name=info["name"],
                                category=info["category"],
                                level=info["level"],
                                confidence=0.9,
                                description=f"Binary signature match at offset {offset}",
                                details={"signature": signature, "offset": offset},
                            )
                        )
                else:
                    if sig_bytes in data:
                        match_offset = data.find(sig_bytes)
                        indicators.append(
                            SecurityIndicator(
                                name=info["name"],
                                category=info["category"],
                                level=info["level"],
                                confidence=0.8,
                                description=f"Binary signature match at offset {match_offset}",
                                details={"signature": signature, "offset": match_offset},
                            )
                        )
            except:
                pass
        return indicators

    def scan_string_signatures(self, data: bytes) -> List[SecurityIndicator]:
        """Scan for string signatures in data."""
        import re
        indicators = []
        try:
            text = data.decode("utf-8", errors="ignore")
        except:
            text = data.decode("latin1", errors="ignore")
        for pattern, info in self.string_signatures.items():
            try:
                flags = 0 if info.get("case_sensitive", False) else re.IGNORECASE
                matches = re.finditer(pattern, text, flags)
                for match in matches:
                    indicators.append(
                        SecurityIndicator(
                            name=info["name"],
                            category=info["category"],
                            level=info["level"],
                            confidence=0.7,
                            description=f"String pattern match: {match.group()}",
                            details={"pattern": pattern, "match": match.group(), "position": match.start()},
                        )
                    )
            except:
                pass
        return indicators

    def evaluate_heuristics(self, data: bytes, **context) -> List[SecurityIndicator]:
        """Evaluate all heuristic rules."""
        indicators = []
        for rule in self.heuristic_rules:
            try:
                if rule["condition"](data, **context):
                    indicators.append(
                        SecurityIndicator(
                            name=rule["name"],
                            category=rule["category"],
                            level=rule["level"],
                            confidence=0.6,
                            description=rule["description"],
                            details={"rule_type": "heuristic"},
                        )
                    )
            except:
                pass
        return indicators


class SignatureBasedAnalyzer(SecurityAnalyzer):
    """Base class for signature-based security analyzers."""
    pass


class HeuristicAnalyzer(SecurityAnalyzer):
    """Base class for heuristic-based security analyzers."""
    pass


class SecurityAnalyzerError(Exception):
    """Base exception for security analyzer errors."""
    pass


class ThreatDetectionError(SecurityAnalyzerError):
    """Exception raised during threat detection."""
    pass


class ConfigurationError(SecurityAnalyzerError):
    """Exception raised for configuration issues."""
    pass
