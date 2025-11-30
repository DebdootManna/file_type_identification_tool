"""
Magic bytes analyzer for the file type identification tool.

This module implements signature-based file type detection using magic bytes
and file signatures with support for both exact and fuzzy matching.
"""

import logging
from typing import Any, Dict, List, Optional

from ..core.signature_db import SignatureDatabase, SignatureMatch
from .base import AnalysisLevel, AnalysisResult, BaseAnalyzer


class MagicBytesAnalyzer(BaseAnalyzer):
    """Analyzer for magic byte and signature-based file type detection."""

    def __init__(self, signature_db: Optional[SignatureDatabase] = None):
        """
        Initialize magic bytes analyzer.

        Args:
            signature_db: Pre-loaded signature database (optional)
        """
        super().__init__(
            name="magic_bytes",
            description="Magic byte and file signature detection",
            priority=100,  # High priority - run first
        )

        self.signature_db = signature_db or SignatureDatabase()

    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if analyzer can process the file.

        Args:
            file_data: Raw file data
            file_path: Optional file path

        Returns:
            True (can analyze any file)
        """
        return len(file_data) > 0

    def analyze(
        self,
        file_data: bytes,
        file_path: str = None,
        analysis_level: AnalysisLevel = AnalysisLevel.STANDARD,
        **kwargs,
    ) -> AnalysisResult:
        """
        Analyze file using magic bytes and signatures.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Depth of analysis
            **kwargs: Additional parameters

        Returns:
            AnalysisResult with detected file types
        """
        result = AnalysisResult(self.name)

        try:
            # Find signature matches
            matches = self.signature_db.analyze_file(file_data, file_path)

            if matches:
                # Use best match as primary result
                best_match = matches[0]
                result.set_file_type(
                    best_match.file_type,
                    self._get_mime_type(best_match),
                    best_match.confidence,
                )

                # Add all matches as indicators
                for match in matches:
                    result.add_indicator(
                        f"signature_match_{match.file_type.replace(' ', '_').lower()}",
                        match.confidence,
                        {
                            "file_type": match.file_type,
                            "category": match.category,
                            "match_details": match.match_details,
                            "signature_info": match.signature_info,
                        },
                    )

                # Add metadata
                result.metadata.update(self._extract_signature_metadata(matches))

                # Perform additional analysis based on level
                if analysis_level in [AnalysisLevel.DEEP, AnalysisLevel.FORENSIC]:
                    self._deep_signature_analysis(file_data, result, matches)

            else:
                # No signature matches found
                result.add_warning("No known file signature detected")
                self._analyze_unknown_format(file_data, result, file_path)

        except Exception as e:
            self.logger.error(f"Error in magic bytes analysis: {e}")
            result.add_error(f"Analysis failed: {str(e)}")

        return result

    def _get_mime_type(self, match: SignatureMatch) -> str:
        """
        Get MIME type for signature match.

        Args:
            match: Signature match result

        Returns:
            MIME type string
        """
        # MIME type mappings for common file types
        mime_mappings = {
            "Portable Executable": "application/x-executable",
            "ELF": "application/x-executable",
            "Mach-O": "application/x-mach-binary",
            "ZIP Archive": "application/zip",
            "RAR Archive": "application/x-rar-compressed",
            "7-Zip Archive": "application/x-7z-compressed",
            "PDF Document": "application/pdf",
            "JPEG Image": "image/jpeg",
            "PNG Image": "image/png",
            "GIF Image": "image/gif",
            "Bitmap Image": "image/bmp",
            "TIFF Image": "image/tiff",
            "MP3 Audio": "audio/mpeg",
            "WAV Audio": "audio/wav",
            "AVI Video": "video/x-msvideo",
            "MP4 Video": "video/mp4",
            "XML Document": "application/xml",
            "SQLite Database": "application/x-sqlite3",
            "Windows Registry Hive": "application/x-ms-registry",
        }

        return mime_mappings.get(match.file_type, "application/octet-stream")

    def _extract_signature_metadata(
        self, matches: List[SignatureMatch]
    ) -> Dict[str, Any]:
        """
        Extract metadata from signature matches.

        Args:
            matches: List of signature matches

        Returns:
            Metadata dictionary
        """
        metadata = {
            "total_matches": len(matches),
            "categories": list(set(match.category for match in matches)),
            "confidence_scores": [match.confidence for match in matches],
            "matched_types": [match.file_type for match in matches],
        }

        # Add best match details
        if matches:
            best_match = matches[0]
            metadata.update(
                {
                    "primary_type": best_match.file_type,
                    "primary_category": best_match.category,
                    "primary_confidence": best_match.confidence,
                    "extensions": best_match.signature_info.get("extensions", []),
                }
            )

        return metadata

    def _deep_signature_analysis(
        self, file_data: bytes, result: AnalysisResult, matches: List[SignatureMatch]
    ):
        """
        Perform deep signature analysis.

        Args:
            file_data: Raw file data
            result: Analysis result to update
            matches: Signature matches
        """
        # Analyze signature positions and patterns
        signature_positions = []
        for match in matches:
            match_details = match.match_details
            if "offset" in match_details:
                signature_positions.append(
                    {
                        "type": match.file_type,
                        "offset": match_details["offset"],
                        "pattern": match_details.get("pattern", ""),
                    }
                )

        if signature_positions:
            result.metadata["signature_positions"] = signature_positions

        # Check for compound/embedded files
        if len(matches) > 1:
            categories = set(match.category for match in matches)
            if len(categories) > 1:
                result.add_indicator(
                    "compound_file_detected",
                    0.7,
                    {
                        "categories": list(categories),
                        "types": [match.file_type for match in matches],
                    },
                )

        # Analyze signature quality
        exact_matches = [
            m for m in matches if "exact_signature_match" in str(m.confidence)
        ]
        heuristic_matches = [
            m for m in matches if "heuristic_match" in str(m.confidence)
        ]

        result.metadata["analysis_quality"] = {
            "exact_matches": len(exact_matches),
            "heuristic_matches": len(heuristic_matches),
            "total_confidence": sum(m.confidence for m in matches),
        }

    def _analyze_unknown_format(
        self, file_data: bytes, result: AnalysisResult, file_path: str = None
    ):
        """
        Analyze files with unknown signatures.

        Args:
            file_data: Raw file data
            result: Analysis result to update
            file_path: Optional file path
        """
        # Basic format guessing based on content patterns
        guesses = []

        # Check for text-based formats
        if self._appears_to_be_text(file_data):
            guesses.extend(self._guess_text_format(file_data))

        # Check for binary patterns
        if self._appears_to_be_binary(file_data):
            guesses.extend(self._guess_binary_format(file_data))

        # Check for encrypted/compressed data
        if self._appears_to_be_encrypted(file_data):
            guesses.append(
                {
                    "type": "Encrypted/Compressed Data",
                    "confidence": 0.6,
                    "reason": "High entropy suggests encryption or compression",
                }
            )

        # Add guesses as low-confidence indicators
        for guess in guesses:
            result.add_indicator(
                f"format_guess_{guess['type'].replace(' ', '_').lower()}",
                guess["confidence"],
                {"guessed_type": guess["type"], "reason": guess["reason"]},
            )

        # Extension-based fallback
        if file_path:
            ext_matches = self.signature_db.match_by_extension(file_path)
            if ext_matches:
                best_ext = ext_matches[0]
                result.add_indicator(
                    "extension_based_guess",
                    best_ext.confidence,
                    {"type": best_ext.file_type, "extension": file_path[-4:]},
                )

    def _appears_to_be_text(self, data: bytes) -> bool:
        """Check if data appears to be text-based."""
        if not data:
            return False

        # Sample first 1KB
        sample = data[:1024]

        # Check for null bytes (binary indicator)
        if b"\x00" in sample:
            return False

        # Calculate printable character ratio
        printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
        ratio = printable / len(sample)

        return ratio > 0.7

    def _appears_to_be_binary(self, data: bytes) -> bool:
        """Check if data appears to be binary."""
        if not data:
            return False

        # Sample first 1KB
        sample = data[:1024]

        # Check for null bytes
        null_count = sample.count(0)
        null_ratio = null_count / len(sample)

        # Check for high byte values
        high_byte_count = sum(1 for b in sample if b > 127)
        high_byte_ratio = high_byte_count / len(sample)

        return null_ratio > 0.1 or high_byte_ratio > 0.3

    def _appears_to_be_encrypted(self, data: bytes) -> bool:
        """Check if data appears to be encrypted or compressed."""
        if len(data) < 256:
            return False

        # Calculate Shannon entropy
        entropy = self._calculate_entropy(data[:1024])
        return entropy > 7.5

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        import math
        from collections import Counter

        counts = Counter(data)
        length = len(data)

        entropy = 0.0
        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _guess_text_format(self, data: bytes) -> List[Dict[str, Any]]:
        """Guess text-based file formats."""
        guesses = []
        text_sample = data[:2048].decode("utf-8", errors="ignore")

        # Common text format patterns
        patterns = {
            "JSON": ["{", "}", '":', "null", "true", "false"],
            "XML/HTML": ["<", ">", "<?xml", "<!DOCTYPE", "<html"],
            "CSV": [",", "\n", '"'],
            "Python Script": ["def ", "import ", "from ", "if __name__"],
            "Shell Script": ["#!/bin/", "echo ", "$", "export "],
            "JavaScript": ["function ", "var ", "let ", "const ", "console."],
            "Configuration File": ["=", "[", "]", "#"],
        }

        for format_name, format_patterns in patterns.items():
            matches = sum(1 for pattern in format_patterns if pattern in text_sample)
            if matches >= 2:  # At least 2 patterns must match
                confidence = min(0.6, matches * 0.15)
                guesses.append(
                    {
                        "type": format_name,
                        "confidence": confidence,
                        "reason": f"Matched {matches} text patterns",
                    }
                )

        return guesses

    def _guess_binary_format(self, data: bytes) -> List[Dict[str, Any]]:
        """Guess binary file formats."""
        guesses = []

        # Look for common binary patterns
        if len(data) > 16:
            # Check for executable patterns
            if data[0:2] == b"MZ":  # DOS header
                guesses.append(
                    {
                        "type": "DOS Executable",
                        "confidence": 0.4,
                        "reason": "DOS MZ header found",
                    }
                )

            # Check for archive patterns
            if b"PK" in data[:10]:  # ZIP-like
                guesses.append(
                    {
                        "type": "Archive File",
                        "confidence": 0.4,
                        "reason": "PK signature suggests ZIP-like archive",
                    }
                )

            # Check for media patterns
            if data[4:12] == b"ftypmp4" or data[4:8] == b"ftyp":
                guesses.append(
                    {
                        "type": "Media File",
                        "confidence": 0.5,
                        "reason": "Media container signature detected",
                    }
                )

        return guesses

    def get_supported_types(self) -> List[str]:
        """Get list of supported file types."""
        supported_types = []
        for category, types in self.signature_db.get_supported_types().items():
            supported_types.extend(types)
        return supported_types

    def get_required_data_size(self) -> int:
        """Get minimum bytes required for analysis."""
        return 32  # Need at least signature bytes

    def configure(self, config: Dict[str, Any]):
        """Configure analyzer with settings."""
        super().configure(config)

        # Reload signature database if path changed
        if "signature_db_path" in config:
            self.signature_db = SignatureDatabase(config["signature_db_path"])
