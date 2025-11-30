"""
Base analyzer class for file type identification tool.

This module provides the abstract base class that all analyzers must inherit from,
defining the common interface for file analysis components.
"""

import logging
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional


class AnalysisLevel(Enum):
    """Analysis depth levels."""

    BASIC = "basic"  # Quick signature and magic byte detection
    STANDARD = "standard"  # Include entropy, strings, and heuristics
    DEEP = "deep"  # Full structural parsing and metadata
    FORENSIC = "forensic"  # Security analysis and anomaly detection


class ConfidenceLevel(Enum):
    """Confidence levels for analysis results."""

    VERY_LOW = 0.1
    LOW = 0.3
    MEDIUM = 0.5
    HIGH = 0.7
    VERY_HIGH = 0.9
    CERTAIN = 1.0


class AnalysisResult:
    """Container for analysis results."""

    def __init__(self, analyzer_name: str):
        self.analyzer_name = analyzer_name
        self.file_type = None
        self.mime_type = None
        self.confidence = 0.0
        self.metadata = {}
        self.indicators = []
        self.warnings = []
        self.errors = []
        self.raw_data = {}

    def add_indicator(
        self, indicator: str, confidence: float, details: Dict[str, Any] = None
    ):
        """Add a detection indicator."""
        self.indicators.append(
            {"indicator": indicator, "confidence": confidence, "details": details or {}}
        )

    def add_warning(self, warning: str):
        """Add a warning message."""
        self.warnings.append(warning)

    def add_error(self, error: str):
        """Add an error message."""
        self.errors.append(error)

    def set_file_type(
        self, file_type: str, mime_type: str = None, confidence: float = 0.0
    ):
        """Set the identified file type."""
        self.file_type = file_type
        self.mime_type = mime_type
        self.confidence = confidence

    def update_confidence(self, new_confidence: float):
        """Update confidence score."""
        self.confidence = max(self.confidence, new_confidence)

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "analyzer": self.analyzer_name,
            "file_type": self.file_type,
            "mime_type": self.mime_type,
            "confidence": self.confidence,
            "metadata": self.metadata,
            "indicators": self.indicators,
            "warnings": self.warnings,
            "errors": self.errors,
            "raw_data": self.raw_data if self.raw_data else None,
        }


class BaseAnalyzer(ABC):
    """Abstract base class for all file analyzers."""

    def __init__(self, name: str, description: str = "", priority: int = 50):
        """
        Initialize analyzer.

        Args:
            name: Analyzer name
            description: Description of analyzer functionality
            priority: Execution priority (higher = runs first)
        """
        self.name = name
        self.description = description
        self.priority = priority
        self.logger = logging.getLogger(f"analyzer.{name}")
        self.enabled = True

    def __str__(self):
        return f"{self.name} ({self.description})"

    def __repr__(self):
        return f"<{self.__class__.__name__}: {self.name}>"

    @abstractmethod
    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if this analyzer can process the given file.

        Args:
            file_data: Raw file data (first N bytes)
            file_path: Optional file path for extension checking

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
    ) -> AnalysisResult:
        """
        Analyze the file and return results.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Depth of analysis to perform
            **kwargs: Additional analysis parameters

        Returns:
            AnalysisResult object containing findings
        """
        pass

    def get_supported_types(self) -> List[str]:
        """
        Get list of file types this analyzer supports.

        Returns:
            List of supported file type identifiers
        """
        return []

    def get_required_data_size(self) -> int:
        """
        Get minimum number of bytes required for analysis.

        Returns:
            Minimum bytes needed (0 = any amount)
        """
        return 0

    def configure(self, config: Dict[str, Any]):
        """
        Configure analyzer with settings.

        Args:
            config: Configuration dictionary
        """
        self.enabled = config.get("enabled", True)

    def validate_input(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Validate input data before analysis.

        Args:
            file_data: File data to validate
            file_path: Optional file path

        Returns:
            True if input is valid
        """
        if not file_data:
            return False

        required_size = self.get_required_data_size()
        if required_size > 0 and len(file_data) < required_size:
            return False

        return True

    def log_analysis(self, file_path: str, result: AnalysisResult):
        """Log analysis results."""
        if result.file_type:
            self.logger.info(
                f"Identified {file_path} as {result.file_type} "
                f"(confidence: {result.confidence:.2f})"
            )
        else:
            self.logger.debug(f"No identification for {file_path}")


class SignatureAnalyzer(BaseAnalyzer):
    """Base class for signature-based analyzers."""

    def __init__(self, name: str, signatures: Dict[str, Any], **kwargs):
        """
        Initialize signature analyzer.

        Args:
            name: Analyzer name
            signatures: Signature patterns to match
        """
        super().__init__(name, **kwargs)
        self.signatures = signatures

    def match_signature(self, data: bytes, signature: str, offset: int = 0) -> bool:
        """
        Match a hex signature against data.

        Args:
            data: Data to search
            signature: Hex string signature (e.g., "4D5A")
            offset: Byte offset to check

        Returns:
            True if signature matches
        """
        try:
            # Convert hex string to bytes
            sig_bytes = bytes.fromhex(signature)
            if offset + len(sig_bytes) > len(data):
                return False
            return data[offset : offset + len(sig_bytes)] == sig_bytes
        except (ValueError, TypeError):
            self.logger.error(f"Invalid signature format: {signature}")
            return False

    def find_signature_matches(self, data: bytes) -> List[Dict[str, Any]]:
        """
        Find all matching signatures in data.

        Args:
            data: Data to search

        Returns:
            List of signature matches
        """
        matches = []

        for category, types in self.signatures.items():
            for type_name, type_info in types.items():
                if "signatures" not in type_info:
                    continue

                for sig_info in type_info["signatures"]:
                    pattern = sig_info.get("pattern", "")
                    offset = sig_info.get("offset", 0)

                    if self.match_signature(data, pattern, offset):
                        matches.append(
                            {
                                "category": category,
                                "type": type_name,
                                "signature": sig_info,
                                "type_info": type_info,
                            }
                        )

        return matches


class HeuristicAnalyzer(BaseAnalyzer):
    """Base class for heuristic-based analyzers."""

    def __init__(self, name: str, patterns: List[str] = None, **kwargs):
        """
        Initialize heuristic analyzer.

        Args:
            name: Analyzer name
            patterns: List of regex patterns for detection
        """
        super().__init__(name, **kwargs)
        self.patterns = patterns or []

    def extract_strings(
        self, data: bytes, min_length: int = 4, max_strings: int = 100
    ) -> List[str]:
        """
        Extract printable strings from data.

        Args:
            data: Raw data
            min_length: Minimum string length
            max_strings: Maximum strings to extract

        Returns:
            List of extracted strings
        """
        import re

        # Extract ASCII strings
        ascii_strings = re.findall(
            rb"[\x20-\x7E]{" + str(min_length).encode() + rb",}", data
        )

        # Extract Unicode strings (UTF-16)
        unicode_strings = re.findall(
            rb"(?:[\x20-\x7E]\x00){" + str(min_length).encode() + rb",}", data
        )

        # Combine and decode
        strings = []

        # Process ASCII strings
        for s in ascii_strings[:max_strings]:
            try:
                strings.append(s.decode("ascii", errors="ignore"))
            except:
                continue

        # Process Unicode strings
        for s in unicode_strings[: max_strings // 2]:
            try:
                # Remove null bytes and decode
                cleaned = s.replace(b"\x00", b"")
                strings.append(cleaned.decode("ascii", errors="ignore"))
            except:
                continue

        return strings[:max_strings]

    def calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.

        Args:
            data: Data to analyze

        Returns:
            Entropy value (0-8)
        """
        import math
        from collections import Counter

        if not data:
            return 0.0

        # Count byte frequencies
        counts = Counter(data)
        length = len(data)

        # Calculate entropy
        entropy = 0.0
        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def analyze_byte_distribution(self, data: bytes) -> Dict[str, Any]:
        """
        Analyze byte distribution patterns.

        Args:
            data: Data to analyze

        Returns:
            Distribution analysis results
        """
        from collections import Counter

        if not data:
            return {}

        counts = Counter(data)
        length = len(data)

        # Calculate statistics
        unique_bytes = len(counts)
        max_frequency = max(counts.values()) if counts else 0
        min_frequency = min(counts.values()) if counts else 0

        # Detect patterns
        null_bytes = counts.get(0, 0)
        printable_ascii = sum(counts.get(i, 0) for i in range(32, 127))

        return {
            "unique_bytes": unique_bytes,
            "max_frequency": max_frequency,
            "min_frequency": min_frequency,
            "null_byte_ratio": null_bytes / length,
            "printable_ascii_ratio": printable_ascii / length,
            "byte_distribution": dict(counts.most_common(10)),
        }


class AnalyzerError(Exception):
    """Base exception for analyzer errors."""

    pass


class AnalyzerConfigError(AnalyzerError):
    """Configuration-related analyzer error."""

    pass


class AnalyzerDataError(AnalyzerError):
    """Data-related analyzer error."""

    pass
