"""
Obfuscation detector for the File Type Identification Tool.

This module implements detection of various obfuscation techniques including
code obfuscation, data hiding, packing, and other anti-analysis methods.
"""

import logging
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from .base import (
    AnalysisLevel,
    HeuristicAnalyzer,
    SecurityIndicator,
    SecurityResult,
    ThreatCategory,
    ThreatLevel,
)


class ObfuscationDetector(HeuristicAnalyzer):
    """Detector for various obfuscation techniques."""

    def __init__(self):
        """Initialize obfuscation detector."""
        super().__init__(
            name="obfuscation_detector",
            description="Detection of obfuscation and anti-analysis techniques",
            priority=70,
        )

        # Load common obfuscation patterns
        self._load_obfuscation_patterns()

        # Setup heuristic rules
        self._setup_heuristic_rules()

    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if analyzer can process the file.

        Args:
            file_data: Raw file data
            file_path: Optional file path

        Returns:
            True if analyzer can process this file
        """
        return len(file_data) > 0

    def analyze(
        self,
        file_data: bytes,
        file_path: str = None,
        analysis_level: AnalysisLevel = AnalysisLevel.STANDARD,
        **kwargs,
    ) -> SecurityResult:
        """
        Analyze file for obfuscation techniques.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Analysis level
            **kwargs: Additional analysis parameters

        Returns:
            SecurityResult with obfuscation analysis
        """
        result = SecurityResult(self.name)

        try:
            # Entropy-based obfuscation detection
            entropy_indicators = self._analyze_entropy_obfuscation(file_data)
            for indicator in entropy_indicators:
                result.add_indicator(indicator)

            # String obfuscation detection
            string_indicators = self._analyze_string_obfuscation(file_data)
            for indicator in string_indicators:
                result.add_indicator(indicator)

            # Binary signature-based detection
            binary_indicators = self.scan_binary_signatures(file_data)
            for indicator in binary_indicators:
                result.add_indicator(indicator)

            # Pattern-based detection
            pattern_indicators = self.scan_string_signatures(file_data)
            for indicator in pattern_indicators:
                result.add_indicator(indicator)

            # Heuristic analysis
            heuristic_indicators = self.evaluate_heuristics(
                file_data, file_path=file_path
            )
            for indicator in heuristic_indicators:
                result.add_indicator(indicator)

            # Structure-based analysis for specific file types
            if file_path:
                # We can use file_path to guess type if needed, or pass it from Engine
                # For now just use it as is
                pass

            # Add metadata
            result.metadata.update(
                {
                    "entropy": self._calculate_entropy(file_data),
                    "compression_ratio": self._estimate_compression_ratio(file_data),
                    "string_patterns": self._analyze_string_patterns(file_data),
                    "byte_distribution": self._analyze_byte_distribution(file_data),
                }
            )

        except Exception as e:
            self.logger.error(f"Error in obfuscation analysis: {e}")
            result.add_error(f"Obfuscation analysis failed: {str(e)}")

        return result

    def _load_obfuscation_patterns(self):
        """Load common obfuscation patterns and signatures."""
        # Known packer signatures
        packer_signatures = {
            "UPX0": {
                "name": "UPX Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.MEDIUM,
            },
            "UPX1": {
                "name": "UPX Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.MEDIUM,
            },
            "UPX2": {
                "name": "UPX Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.MEDIUM,
            },
            "MPRESS1": {
                "name": "MPRESS Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.MEDIUM,
            },
            "MPRESS2": {
                "name": "MPRESS Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.MEDIUM,
            },
            "4D45544153434F5045": {  # METASCOPE
                "name": "Themida Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.HIGH,
            },
            "56697274756F7A20": {  # Virtuoz
                "name": "VMProtect Packer",
                "category": ThreatCategory.PACKED,
                "level": ThreatLevel.HIGH,
            },
        }

        for signature, info in packer_signatures.items():
            self.add_binary_signature(
                signature, info["name"], info["category"], info["level"]
            )

        # Common obfuscation string patterns
        obfuscation_patterns = {
            r"eval\s*\(\s*[\"'][^\"']+[\"']\s*\)": {
                "name": "Dynamic Code Execution (eval)",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.MEDIUM,
            },
            r"exec\s*\(\s*[\"'][^\"']+[\"']\s*\)": {
                "name": "Dynamic Code Execution (exec)",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.MEDIUM,
            },
            r"[A-Za-z0-9+/]{100,}={0,2}": {  # Base64-like patterns
                "name": "Base64 Encoded Data",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.LOW,
            },
            r"\\x[0-9a-fA-F]{2}": {
                "name": "Hex Encoded Strings",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.LOW,
            },
            r"String\.fromCharCode\s*\(": {
                "name": "Character Code Obfuscation",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.MEDIUM,
            },
            r"unescape\s*\(": {
                "name": "URL Decode Obfuscation",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.LOW,
            },
            r"[A-Za-z_][A-Za-z0-9_]*\s*=\s*[\"'][A-Za-z0-9+/=]{50,}[\"']": {
                "name": "Large Encoded Variable Assignment",
                "category": ThreatCategory.OBFUSCATED,
                "level": ThreatLevel.LOW,
            },
        }

        for pattern, info in obfuscation_patterns.items():
            self.add_string_signature(
                pattern, info["name"], info["category"], info["level"]
            )

    def _setup_heuristic_rules(self):
        """Setup heuristic rules for obfuscation detection."""

        def high_entropy_rule(data: bytes, **context) -> bool:
            """Detect high entropy indicating compression/encryption."""
            entropy = self._calculate_entropy(data[:8192])
            return entropy > 7.8

        def low_compression_rule(data: bytes, **context) -> bool:
            """Detect data that doesn't compress well (already compressed/encrypted)."""
            ratio = self._estimate_compression_ratio(data[:8192])
            return ratio > 0.95

        def unusual_string_density_rule(data: bytes, **context) -> bool:
            """Detect unusual string density patterns."""
            try:
                text = data.decode("utf-8", errors="ignore")
                words = len(text.split())
                chars = len(text.strip())
                if chars > 0:
                    density = words / chars
                    return (
                        density < 0.05 or density > 0.5
                    )  # Very low or high word density
            except:
                pass
            return False

        def repeated_patterns_rule(data: bytes, **context) -> bool:
            """Detect excessive pattern repetition."""
            sample = data[:4096]
            if len(sample) < 100:
                return False

            # Count 4-byte patterns
            patterns = Counter()
            for i in range(len(sample) - 3):
                pattern = sample[i : i + 4]
                patterns[pattern] += 1

            # Check if any pattern repeats too much
            most_common = patterns.most_common(1)
            if most_common:
                count, total = most_common[0][1], len(sample) // 4
                return count / total > 0.1

            return False

        def suspicious_pe_sections_rule(data: bytes, **context) -> bool:
            """Detect suspicious PE section characteristics."""
            file_type = context.get("file_type", "").lower()
            if "executable" not in file_type and "pe" not in file_type:
                return False

            # Basic PE header check
            if len(data) < 64 or data[:2] != b"MZ":
                return False

            # Look for suspicious section names or characteristics
            suspicious_sections = [b"UPX0", b"UPX1", b".themida", b".vmp", b".aspack"]
            for section in suspicious_sections:
                if section in data:
                    return True

            return False

        # Add heuristic rules
        self.add_heuristic_rule(
            "high_entropy",
            high_entropy_rule,
            ThreatCategory.ENCRYPTED,
            ThreatLevel.LOW,
            "File has very high entropy suggesting encryption or compression",
        )

        self.add_heuristic_rule(
            "low_compression",
            low_compression_rule,
            ThreatCategory.PACKED,
            ThreatLevel.LOW,
            "File doesn't compress well, possibly already packed",
        )

        self.add_heuristic_rule(
            "unusual_string_density",
            unusual_string_density_rule,
            ThreatCategory.OBFUSCATED,
            ThreatLevel.LOW,
            "Unusual string density pattern detected",
        )

        self.add_heuristic_rule(
            "repeated_patterns",
            repeated_patterns_rule,
            ThreatCategory.OBFUSCATED,
            ThreatLevel.LOW,
            "Excessive pattern repetition detected",
        )

        self.add_heuristic_rule(
            "suspicious_pe_sections",
            suspicious_pe_sections_rule,
            ThreatCategory.PACKED,
            ThreatLevel.MEDIUM,
            "Suspicious PE section characteristics detected",
        )

    def _analyze_entropy_obfuscation(self, data: bytes) -> List[SecurityIndicator]:
        """Analyze entropy patterns for obfuscation indicators."""
        indicators = []

        if len(data) < 256:
            return indicators

        # Calculate entropy for chunks
        chunk_size = 1024
        entropies = []

        for i in range(0, len(data), chunk_size):
            chunk = data[i : i + chunk_size]
            if len(chunk) >= 64:  # Minimum chunk size
                entropy = self._calculate_entropy(chunk)
                entropies.append(entropy)

        if not entropies:
            return indicators

        avg_entropy = sum(entropies) / len(entropies)
        max_entropy = max(entropies)
        entropy_variance = sum((e - avg_entropy) ** 2 for e in entropies) / len(
            entropies
        )

        # High average entropy
        if avg_entropy > 7.5:
            indicators.append(
                SecurityIndicator(
                    name="High Average Entropy",
                    category=ThreatCategory.ENCRYPTED,
                    level=ThreatLevel.MEDIUM if avg_entropy > 7.8 else ThreatLevel.LOW,
                    confidence=0.7,
                    description=f"Average entropy {avg_entropy:.2f} suggests encryption or compression",
                    details={"average_entropy": avg_entropy},
                )
            )

        # High entropy variance (mixed encrypted/plain sections)
        if entropy_variance > 2.0:
            indicators.append(
                SecurityIndicator(
                    name="High Entropy Variance",
                    category=ThreatCategory.OBFUSCATED,
                    level=ThreatLevel.LOW,
                    confidence=0.6,
                    description="High entropy variance suggests mixed obfuscated/plain sections",
                    details={"entropy_variance": entropy_variance},
                )
            )

        return indicators

    def _analyze_string_obfuscation(self, data: bytes) -> List[SecurityIndicator]:
        """Analyze string patterns for obfuscation indicators."""
        indicators = []

        try:
            # Try to decode as text
            text = data.decode("utf-8", errors="ignore")
        except:
            text = data.decode("latin1", errors="ignore")

        if len(text) < 100:
            return indicators

        # Check for base64-like patterns
        base64_pattern = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
        base64_matches = base64_pattern.findall(text)

        if len(base64_matches) > 5:
            total_base64_len = sum(len(match) for match in base64_matches)
            if total_base64_len > len(text) * 0.3:
                indicators.append(
                    SecurityIndicator(
                        name="Excessive Base64 Content",
                        category=ThreatCategory.OBFUSCATED,
                        level=ThreatLevel.LOW,
                        confidence=0.6,
                        description="High concentration of Base64-like encoded strings",
                        details={
                            "base64_matches": len(base64_matches),
                            "coverage_ratio": total_base64_len / len(text),
                        },
                    )
                )

        # Check for hex-encoded strings
        hex_pattern = re.compile(r"\\x[0-9a-fA-F]{2}")
        hex_matches = hex_pattern.findall(text)

        if len(hex_matches) > 10:
            indicators.append(
                SecurityIndicator(
                    name="Hex-Encoded Strings",
                    category=ThreatCategory.OBFUSCATED,
                    level=ThreatLevel.LOW,
                    confidence=0.7,
                    description="Multiple hex-encoded string literals found",
                    details={"hex_matches": len(hex_matches)},
                )
            )

        # Check for excessive string concatenation
        concat_patterns = [
            r'"\s*\+\s*"',  # JavaScript/C-style
            r"'\s*\+\s*'",
            r'"\s*\.\s*"',  # PHP-style
            r"'\s*\.\s*'",
        ]

        total_concat_matches = 0
        for pattern in concat_patterns:
            matches = len(re.findall(pattern, text))
            total_concat_matches += matches

        if total_concat_matches > 20:
            indicators.append(
                SecurityIndicator(
                    name="Excessive String Concatenation",
                    category=ThreatCategory.OBFUSCATED,
                    level=ThreatLevel.LOW,
                    confidence=0.5,
                    description="Excessive string concatenation may indicate obfuscation",
                    details={"concatenation_count": total_concat_matches},
                )
            )

        return indicators

    def _analyze_structure_obfuscation(
        self, data: bytes, file_type: str
    ) -> List[SecurityIndicator]:
        """Analyze file structure for obfuscation indicators."""
        indicators = []

        file_type_lower = file_type.lower()

        # PE file analysis
        if "executable" in file_type_lower or "pe" in file_type_lower:
            pe_indicators = self._analyze_pe_obfuscation(data)
            indicators.extend(pe_indicators)

        # Script file analysis
        elif any(
            script_type in file_type_lower
            for script_type in ["javascript", "python", "powershell", "script"]
        ):
            script_indicators = self._analyze_script_obfuscation(data)
            indicators.extend(script_indicators)

        return indicators

    def _analyze_pe_obfuscation(self, data: bytes) -> List[SecurityIndicator]:
        """Analyze PE files for obfuscation indicators."""
        indicators = []

        if len(data) < 1024 or data[:2] != b"MZ":
            return indicators

        try:
            # Basic PE header parsing
            pe_offset = int.from_bytes(data[60:64], "little")
            if pe_offset + 4 > len(data) or data[pe_offset : pe_offset + 2] != b"PE":
                return indicators

            # Check for suspicious section names
            suspicious_names = [
                b"UPX0",
                b"UPX1",
                b"UPX2",
                b".themida",
                b".vmp",
                b".aspack",
                b".rlpack",
                b".petite",
                b".yoda",
            ]

            for name in suspicious_names:
                if name in data:
                    indicators.append(
                        SecurityIndicator(
                            name=f"Suspicious PE Section: {name.decode('latin1', errors='ignore')}",
                            category=ThreatCategory.PACKED,
                            level=ThreatLevel.MEDIUM,
                            confidence=0.8,
                            description="PE file contains suspicious section names associated with packers",
                            details={
                                "section_name": name.decode("latin1", errors="ignore")
                            },
                        )
                    )

            # Check for unusual entry point
            # This is a simplified check - real implementation would need proper PE parsing
            if b"KERNEL32" not in data and b"kernel32" not in data:
                # PE without kernel32 imports is suspicious
                pass  # More sophisticated analysis needed

        except Exception as e:
            self.logger.debug(f"Error in PE analysis: {e}")

        return indicators

    def _analyze_script_obfuscation(self, data: bytes) -> List[SecurityIndicator]:
        """Analyze script files for obfuscation indicators."""
        indicators = []

        try:
            text = data.decode("utf-8", errors="ignore")
        except:
            text = data.decode("latin1", errors="ignore")

        if len(text) < 50:
            return indicators

        # Check for minified/compressed code
        lines = text.split("\n")
        if lines:
            avg_line_length = sum(len(line) for line in lines) / len(lines)
            if avg_line_length > 200:  # Very long lines suggest minification
                indicators.append(
                    SecurityIndicator(
                        name="Minified Script Code",
                        category=ThreatCategory.OBFUSCATED,
                        level=ThreatLevel.LOW,
                        confidence=0.5,
                        description="Script appears to be minified or compressed",
                        details={"average_line_length": avg_line_length},
                    )
                )

        # Check for variable name obfuscation
        var_pattern = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b")
        variables = var_pattern.findall(text)

        if variables:
            # Count single-character and short variable names
            short_vars = [v for v in variables if len(v) <= 2]
            short_ratio = len(short_vars) / len(variables)

            if short_ratio > 0.7:  # More than 70% short variable names
                indicators.append(
                    SecurityIndicator(
                        name="Variable Name Obfuscation",
                        category=ThreatCategory.OBFUSCATED,
                        level=ThreatLevel.LOW,
                        confidence=0.6,
                        description="High ratio of short/obfuscated variable names",
                        details={"short_var_ratio": short_ratio},
                    )
                )

        return indicators

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        counts = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _estimate_compression_ratio(self, data: bytes) -> float:
        """Estimate compression ratio using zlib."""
        try:
            import zlib

            compressed = zlib.compress(data[:8192], level=6)
            return len(compressed) / len(data[:8192])
        except:
            return 1.0

    def _analyze_string_patterns(self, data: bytes) -> Dict[str, Any]:
        """Analyze string patterns in data."""
        try:
            text = data.decode("utf-8", errors="ignore")
        except:
            text = data.decode("latin1", errors="ignore")

        patterns = {
            "total_length": len(text),
            "line_count": len(text.split("\n")),
            "word_count": len(text.split()),
            "unique_chars": len(set(text)),
            "digit_ratio": sum(c.isdigit() for c in text) / len(text) if text else 0,
            "alpha_ratio": sum(c.isalpha() for c in text) / len(text) if text else 0,
            "space_ratio": sum(c.isspace() for c in text) / len(text) if text else 0,
        }

        return patterns

    def _analyze_byte_distribution(self, data: bytes) -> Dict[str, Any]:
        """Analyze byte value distribution."""
        if not data:
            return {}

        counts = Counter(data)
        length = len(data)

        distribution = {
            "unique_bytes": len(counts),
            "most_common_byte": counts.most_common(1)[0] if counts else (0, 0),
            "null_byte_ratio": counts.get(0, 0) / length,
            "printable_ratio": sum(counts.get(i, 0) for i in range(32, 127)) / length,
            "high_byte_ratio": sum(counts.get(i, 0) for i in range(128, 256)) / length,
        }

        return distribution

    def get_supported_types(self) -> List[str]:
        """Get list of supported file types."""
        return [
            "Executable",
            "Script",
            "JavaScript",
            "Python",
            "PowerShell",
            "Binary",
            "Text",
        ]

    def get_required_data_size(self) -> int:
        """Get minimum bytes required for analysis."""
        return 256
