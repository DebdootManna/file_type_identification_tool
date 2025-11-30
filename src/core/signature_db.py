"""
Signature database module for the file type identification tool.

This module manages file type signatures, provides matching capabilities,
and supports both exact and heuristic pattern matching.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import get_config


class SignatureMatch:
    """Represents a signature match result."""

    def __init__(
        self,
        file_type: str,
        category: str,
        confidence: float,
        signature_info: Dict[str, Any],
        match_details: Dict[str, Any] = None,
    ):
        """
        Initialize signature match.

        Args:
            file_type: Detected file type
            category: File category
            confidence: Match confidence (0.0-1.0)
            signature_info: Information about the matched signature
            match_details: Additional match details
        """
        self.file_type = file_type
        self.category = category
        self.confidence = confidence
        self.signature_info = signature_info
        self.match_details = match_details or {}

    def __str__(self):
        return f"{self.file_type} ({self.confidence:.2f})"

    def __repr__(self):
        return f"<SignatureMatch: {self.file_type} - {self.confidence:.2f}>"


class SignatureDatabase:
    """File signature database and matching engine."""

    def __init__(self, database_path: Optional[str] = None):
        """
        Initialize signature database.

        Args:
            database_path: Path to signature database file
        """
        self.config = get_config()
        self.logger = logging.getLogger(__name__)
        self.signatures = {}
        self.confidence_weights = {}
        self.compiled_patterns = {}

        # Load signature database
        self.database_path = database_path or self.config.signatures.database_path
        self.load_database()

        # Load custom signatures if enabled
        if self.config.signatures.enable_custom:
            self.load_custom_signatures()

    def load_database(self):
        """Load signature database from JSON file."""
        try:
            # Find database file
            db_path = self.config.get_data_path(self.database_path)

            if not db_path.exists():
                self.logger.error(f"Signature database not found: {db_path}")
                return

            # Load signatures
            with open(db_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            self.signatures = data.get("signatures", {})
            self.confidence_weights = data.get("confidence_weights", {})

            # Compile heuristic patterns
            self._compile_heuristic_patterns()

            self.logger.info(
                f"Loaded {self._count_signatures()} signatures from {db_path}"
            )

        except Exception as e:
            self.logger.error(f"Error loading signature database: {e}")

    def load_custom_signatures(self):
        """Load custom user signatures."""
        try:
            custom_path = self.config.get_data_path(self.config.signatures.custom_path)

            if not custom_path.exists():
                self.logger.debug("No custom signatures file found")
                return

            with open(custom_path, "r", encoding="utf-8") as f:
                custom_data = json.load(f)

            # Merge custom signatures
            custom_signatures = custom_data.get("signatures", {})
            for category, types in custom_signatures.items():
                if category not in self.signatures:
                    self.signatures[category] = {}
                self.signatures[category].update(types)

            self.logger.info(f"Loaded custom signatures from {custom_path}")

        except Exception as e:
            self.logger.warning(f"Error loading custom signatures: {e}")

    def _compile_heuristic_patterns(self):
        """Compile regex patterns for heuristic matching."""
        self.compiled_patterns = {}

        for category, types in self.signatures.items():
            for type_name, type_info in types.items():
                patterns = type_info.get("heuristic_patterns", [])
                if patterns:
                    compiled = []
                    for pattern in patterns:
                        try:
                            compiled.append(re.compile(pattern.encode(), re.IGNORECASE))
                        except re.error as e:
                            self.logger.warning(
                                f"Invalid regex pattern in {type_name}: {pattern} - {e}"
                            )
                    if compiled:
                        self.compiled_patterns[type_name] = compiled

    def _count_signatures(self) -> int:
        """Count total number of signatures."""
        count = 0
        for category in self.signatures.values():
            for type_info in category.values():
                count += len(type_info.get("signatures", []))
        return count

    def match_signature(self, data: bytes, signature: str, offset: int = 0) -> bool:
        """
        Match a hex signature against data.

        Args:
            data: Data to search
            signature: Hex string signature
            offset: Byte offset to check

        Returns:
            True if signature matches
        """
        try:
            # Convert hex string to bytes
            sig_bytes = bytes.fromhex(signature.replace(" ", ""))

            if offset + len(sig_bytes) > len(data):
                return False

            return data[offset : offset + len(sig_bytes)] == sig_bytes

        except (ValueError, TypeError) as e:
            self.logger.debug(f"Invalid signature format '{signature}': {e}")
            return False

    def find_exact_matches(self, data: bytes) -> List[SignatureMatch]:
        """
        Find exact signature matches in data.

        Args:
            data: Data to analyze

        Returns:
            List of signature matches
        """
        matches = []

        for category, types in self.signatures.items():
            for type_name, type_info in types.items():
                signatures = type_info.get("signatures", [])

                for sig_info in signatures:
                    pattern = sig_info.get("pattern", "")
                    offset = sig_info.get("offset", 0)

                    if self.match_signature(data, pattern, offset):
                        # Check secondary signatures if present
                        if self._check_secondary_signatures(data, type_info):
                            confidence = self.confidence_weights.get(
                                "exact_signature_match", 0.9
                            )

                            match = SignatureMatch(
                                file_type=type_info.get("name", type_name),
                                category=category,
                                confidence=confidence,
                                signature_info=type_info,
                                match_details={
                                    "matched_signature": sig_info,
                                    "offset": offset,
                                    "pattern": pattern,
                                },
                            )
                            matches.append(match)

        return matches

    def _check_secondary_signatures(self, data: bytes, type_info: Dict) -> bool:
        """
        Check secondary signature requirements.

        Args:
            data: Data to check
            type_info: Type information containing secondary checks

        Returns:
            True if all secondary signatures match
        """
        secondary_checks = type_info.get("secondary_checks", [])

        if not secondary_checks:
            return True  # No secondary checks required

        for check in secondary_checks:
            pattern = check.get("pattern", "")
            offset = check.get("offset", 0)
            offset_ref = check.get("offset_reference")

            # Handle dynamic offsets (like PE header reference)
            if offset_ref:
                # For now, skip dynamic offset checks
                # TODO: Implement proper PE header parsing
                continue

            if not self.match_signature(data, pattern, offset):
                return False

        return True

    def find_heuristic_matches(self, data: bytes) -> List[SignatureMatch]:
        """
        Find heuristic pattern matches in data.

        Args:
            data: Data to analyze

        Returns:
            List of heuristic matches
        """
        matches = []

        for type_name, patterns in self.compiled_patterns.items():
            match_count = 0
            total_patterns = len(patterns)

            for pattern in patterns:
                if pattern.search(data):
                    match_count += 1

            if match_count > 0:
                # Calculate confidence based on match ratio
                match_ratio = match_count / total_patterns
                confidence = (
                    self.confidence_weights.get("heuristic_match", 0.6) * match_ratio
                )

                # Find type info
                type_info = self._find_type_info(type_name)
                category = self._find_category(type_name)

                if type_info:
                    match = SignatureMatch(
                        file_type=type_info.get("name", type_name),
                        category=category,
                        confidence=confidence,
                        signature_info=type_info,
                        match_details={
                            "matched_patterns": match_count,
                            "total_patterns": total_patterns,
                            "match_ratio": match_ratio,
                        },
                    )
                    matches.append(match)

        return matches

    def _find_type_info(self, type_name: str) -> Optional[Dict]:
        """Find type information by name."""
        for category, types in self.signatures.items():
            if type_name in types:
                return types[type_name]
        return None

    def _find_category(self, type_name: str) -> str:
        """Find category for type name."""
        for category, types in self.signatures.items():
            if type_name in types:
                return category
        return "unknown"

    def match_by_extension(self, file_path: str) -> List[SignatureMatch]:
        """
        Match file type by extension.

        Args:
            file_path: Path to file

        Returns:
            List of extension-based matches
        """
        matches = []
        extension = Path(file_path).suffix.lower()

        if not extension:
            return matches

        for category, types in self.signatures.items():
            for type_name, type_info in types.items():
                extensions = type_info.get("extensions", [])

                if extension in extensions:
                    confidence = self.confidence_weights.get("extension_match", 0.3)

                    match = SignatureMatch(
                        file_type=type_info.get("name", type_name),
                        category=category,
                        confidence=confidence,
                        signature_info=type_info,
                        match_details={
                            "matched_extension": extension,
                            "all_extensions": extensions,
                        },
                    )
                    matches.append(match)

        return matches

    def analyze_file(self, data: bytes, file_path: str = None) -> List[SignatureMatch]:
        """
        Perform complete signature analysis on file data.

        Args:
            data: File data to analyze
            file_path: Optional file path for extension matching

        Returns:
            List of all signature matches sorted by confidence
        """
        all_matches = []

        # Find exact signature matches
        exact_matches = self.find_exact_matches(data)
        all_matches.extend(exact_matches)

        # Find heuristic matches
        heuristic_matches = self.find_heuristic_matches(data)
        all_matches.extend(heuristic_matches)

        # Find extension matches if file path provided
        if file_path:
            extension_matches = self.match_by_extension(file_path)
            all_matches.extend(extension_matches)

        # Remove duplicates and sort by confidence
        unique_matches = self._deduplicate_matches(all_matches)
        unique_matches.sort(key=lambda x: x.confidence, reverse=True)

        return unique_matches

    def _deduplicate_matches(
        self, matches: List[SignatureMatch]
    ) -> List[SignatureMatch]:
        """
        Remove duplicate matches, keeping highest confidence.

        Args:
            matches: List of signature matches

        Returns:
            Deduplicated matches
        """
        seen_types = {}

        for match in matches:
            key = (match.file_type, match.category)

            if key not in seen_types or match.confidence > seen_types[key].confidence:
                seen_types[key] = match

        return list(seen_types.values())

    def get_supported_types(self) -> Dict[str, List[str]]:
        """
        Get all supported file types by category.

        Returns:
            Dictionary of category -> list of type names
        """
        supported = {}

        for category, types in self.signatures.items():
            supported[category] = [
                info.get("name", name) for name, info in types.items()
            ]

        return supported

    def get_type_info(self, file_type: str) -> Optional[Dict]:
        """
        Get detailed information about a file type.

        Args:
            file_type: File type name to look up

        Returns:
            Type information dictionary or None
        """
        for category, types in self.signatures.items():
            for type_name, type_info in types.items():
                if (
                    type_info.get("name", type_name).lower() == file_type.lower()
                    or type_name.lower() == file_type.lower()
                ):
                    return {"category": category, "type_name": type_name, **type_info}
        return None

    def add_signature(
        self, category: str, type_name: str, signature_info: Dict[str, Any]
    ) -> bool:
        """
        Add a new signature to the database.

        Args:
            category: File category
            type_name: Type identifier
            signature_info: Signature information

        Returns:
            True if added successfully
        """
        try:
            if category not in self.signatures:
                self.signatures[category] = {}

            self.signatures[category][type_name] = signature_info

            # Recompile heuristic patterns if needed
            if "heuristic_patterns" in signature_info:
                self._compile_heuristic_patterns()

            self.logger.info(f"Added signature for {category}/{type_name}")
            return True

        except Exception as e:
            self.logger.error(f"Error adding signature: {e}")
            return False

    def save_custom_signatures(self):
        """Save custom signatures to file."""
        try:
            custom_path = self.config.get_data_path(self.config.signatures.custom_path)

            # Create directory if needed
            custom_path.parent.mkdir(parents=True, exist_ok=True)

            # Save current signatures as custom
            custom_data = {
                "signatures": self.signatures,
                "confidence_weights": self.confidence_weights,
            }

            with open(custom_path, "w", encoding="utf-8") as f:
                json.dump(custom_data, f, indent=2)

            self.logger.info(f"Saved custom signatures to {custom_path}")

        except Exception as e:
            self.logger.error(f"Error saving custom signatures: {e}")

    def reload_database(self):
        """Reload signature database from file."""
        self.signatures = {}
        self.confidence_weights = {}
        self.compiled_patterns = {}

        self.load_database()

        if self.config.signatures.enable_custom:
            self.load_custom_signatures()

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get database statistics.

        Returns:
            Statistics about the signature database
        """
        stats = {
            "total_signatures": self._count_signatures(),
            "categories": len(self.signatures),
            "types_per_category": {},
            "heuristic_patterns": len(self.compiled_patterns),
        }

        for category, types in self.signatures.items():
            stats["types_per_category"][category] = len(types)

        return stats

    def __str__(self):
        """String representation of database."""
        return f"SignatureDatabase({self._count_signatures()} signatures)"

    def __repr__(self):
        """Detailed string representation."""
        stats = self.get_statistics()
        return f"<SignatureDatabase: {stats['total_signatures']} signatures, {stats['categories']} categories>"
