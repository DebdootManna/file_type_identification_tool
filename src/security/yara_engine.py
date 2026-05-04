"""
YARA engine for the File Type Identification Tool.

This module provides YARA rule integration for advanced malware detection
and threat intelligence capabilities. It supports loading custom YARA rules,
scanning files, and reporting detailed match results.
"""

import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import (
    AnalysisLevel,
    SecurityAnalyzer,
    SecurityIndicator,
    SecurityResult,
    ThreatCategory,
    ThreatLevel,
)

try:
    import yara

    YARA_AVAILABLE = True
except ImportError:
    yara = None
    YARA_AVAILABLE = False


class YaraMatch:
    """Container for YARA match results."""

    def __init__(self, rule_name: str, namespace: str = "", tags: List[str] = None):
        """
        Initialize YARA match.

        Args:
            rule_name: Name of matched rule
            namespace: Rule namespace
            tags: List of rule tags
        """
        self.rule_name = rule_name
        self.namespace = namespace
        self.tags = tags or []
        self.strings = []
        self.metadata = {}

    def add_string_match(self, identifier: str, instances: List[tuple]):
        """
        Add string match information.

        Args:
            identifier: String identifier
            instances: List of (offset, length, match) tuples
        """
        self.strings.append({"identifier": identifier, "instances": instances})

    def to_dict(self) -> Dict[str, Any]:
        """Convert match to dictionary."""
        return {
            "rule": self.rule_name,
            "namespace": self.namespace,
            "tags": self.tags,
            "strings": self.strings,
            "metadata": self.metadata,
        }


class YaraEngine(SecurityAnalyzer):
    """YARA-based malware detection engine."""

    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize YARA engine.

        Args:
            rules_path: Path to YARA rules directory
        """
        super().__init__(
            name="yara_engine",
            description="YARA-based malware and threat detection",
            priority=90,  # High priority for malware detection
        )

        self.rules_path = rules_path
        self.compiled_rules = None
        self.rule_files = []
        self.scan_timeout = 30  # Default timeout in seconds

        if not YARA_AVAILABLE:
            self.logger.warning("YARA library not available - engine disabled")
            self.enabled = False
        else:
            self.load_rules()

    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if analyzer can process the file.

        Args:
            file_data: Raw file data
            file_path: Optional file path

        Returns:
            True if YARA is available and rules are loaded
        """
        return self.enabled and self.compiled_rules is not None

    def analyze(
        self,
        file_data: bytes,
        file_path: str = None,
        analysis_level: AnalysisLevel = AnalysisLevel.STANDARD,
        **kwargs,
    ) -> SecurityResult:
        """
        Scan file with YARA rules.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Analysis level
            **kwargs: Additional analysis parameters

        Returns:
            SecurityResult with YARA scan results
        """
        result = SecurityResult(self.name)

        if not self.can_analyze(file_data, file_path):
            result.add_error("YARA engine not available or no rules loaded")
            return result

        try:
            # Scan with YARA rules
            matches = self._scan_data(file_data)

            # Convert matches to security indicators
            for match in matches:
                threat_level = self._determine_threat_level(match)
                threat_category = self._determine_threat_category(match)

                indicator = SecurityIndicator(
                    name=f"YARA Rule: {match.rule_name}",
                    category=threat_category,
                    level=threat_level,
                    confidence=0.9,  # YARA rules are typically high confidence
                    description=f"YARA rule '{match.rule_name}' matched",
                    details=match.to_dict(),
                )

                result.add_indicator(indicator)

            # Add scan metadata
            result.metadata.update(
                {
                    "scan_time": time.time(),
                    "rules_count": len(self.rule_files),
                    "matches_count": len(matches),
                    "timeout": self.scan_timeout,
                }
            )

            if matches:
                self.logger.info(f"YARA scan found {len(matches)} rule matches")
            else:
                self.logger.debug("YARA scan completed with no matches")

        except Exception as e:
            error_msg = f"YARA scan failed: {str(e)}"
            self.logger.error(error_msg)
            result.add_error(error_msg)

        return result

    def load_rules(self, rules_path: Optional[str] = None):
        """
        Load YARA rules from files.

        Args:
            rules_path: Optional path to rules directory
        """
        if not YARA_AVAILABLE:
            self.logger.error("Cannot load rules - YARA not available")
            return

        if rules_path:
            self.rules_path = rules_path

        if not self.rules_path:
            self.logger.warning("No YARA rules path specified")
            return

        try:
            rules_dir = Path(self.rules_path)
            if not rules_dir.exists():
                self.logger.warning(f"YARA rules directory not found: {rules_dir}")
                return

            # Find all .yar and .yara files
            rule_files = []
            for pattern in ["*.yar", "*.yara"]:
                rule_files.extend(rules_dir.glob(pattern))
                rule_files.extend(rules_dir.glob(f"**/{pattern}"))

            if not rule_files:
                self.logger.warning(f"No YARA rule files found in {rules_dir}")
                return

            # Compile rules
            rule_dict = {}
            loaded_count = 0

            for rule_file in rule_files:
                try:
                    namespace = rule_file.stem
                    rule_dict[namespace] = str(rule_file)
                    loaded_count += 1
                except Exception as e:
                    self.logger.warning(f"Error loading rule file {rule_file}: {e}")

            if rule_dict:
                self.compiled_rules = yara.compile(filepaths=rule_dict)
                self.rule_files = list(rule_dict.keys())
                self.logger.info(f"Loaded {loaded_count} YARA rule files")
            else:
                self.logger.error("No valid YARA rules could be loaded")

        except Exception as e:
            self.logger.error(f"Error loading YARA rules: {e}")

    def _scan_data(self, data: bytes) -> List[YaraMatch]:
        """
        Scan data with compiled YARA rules.

        Args:
            data: Data to scan

        Returns:
            List of YARA matches
        """
        if not self.compiled_rules:
            return []

        try:
            # Perform YARA scan with timeout
            yara_matches = self.compiled_rules.match(
                data=data, timeout=self.scan_timeout
            )

            # Convert YARA matches to our format
            matches = []
            for yara_match in yara_matches:
                match = YaraMatch(
                    rule_name=yara_match.rule,
                    namespace=yara_match.namespace,
                    tags=yara_match.tags,
                )

                # Add string matches
                for string in yara_match.strings:
                    instances = [
                        (instance.offset, instance.length, instance.matched_data)
                        for instance in string.instances
                    ]
                    match.add_string_match(string.identifier, instances)

                # Add metadata
                if hasattr(yara_match, "meta"):
                    match.metadata = dict(yara_match.meta)

                matches.append(match)

            return matches

        except yara.TimeoutError:
            self.logger.warning(f"YARA scan timeout after {self.scan_timeout} seconds")
            raise
        except Exception as e:
            self.logger.error(f"YARA scan error: {e}")
            raise

    def _determine_threat_level(self, match: YaraMatch) -> ThreatLevel:
        """
        Determine threat level based on YARA match.

        Args:
            match: YARA match result

        Returns:
            Appropriate threat level
        """
        rule_name = match.rule_name.lower()
        tags = [tag.lower() for tag in match.tags]

        # Critical threats
        critical_indicators = [
            "ransomware",
            "backdoor",
            "rootkit",
            "apt",
            "banker",
            "stealer",
        ]
        if any(indicator in rule_name for indicator in critical_indicators):
            return ThreatLevel.CRITICAL

        if any(indicator in tags for indicator in critical_indicators):
            return ThreatLevel.CRITICAL

        # High threats
        high_indicators = ["malware", "trojan", "virus", "worm", "exploit", "shellcode"]
        if any(indicator in rule_name for indicator in high_indicators):
            return ThreatLevel.HIGH

        if any(indicator in tags for indicator in high_indicators):
            return ThreatLevel.HIGH

        # Medium threats
        medium_indicators = ["suspicious", "packer", "crypter", "obfuscated", "encoded"]
        if any(indicator in rule_name for indicator in medium_indicators):
            return ThreatLevel.MEDIUM

        if any(indicator in tags for indicator in medium_indicators):
            return ThreatLevel.MEDIUM

        # Default to medium for any YARA match
        return ThreatLevel.MEDIUM

    def _determine_threat_category(self, match: YaraMatch) -> ThreatCategory:
        """
        Determine threat category based on YARA match.

        Args:
            match: YARA match result

        Returns:
            Appropriate threat category
        """
        rule_name = match.rule_name.lower()
        tags = [tag.lower() for tag in match.tags]

        # Category mappings
        category_keywords = {
            ThreatCategory.RANSOMWARE: ["ransomware", "crypto", "locky", "wannacry"],
            ThreatCategory.TROJAN: ["trojan", "rat", "banker", "stealer"],
            ThreatCategory.VIRUS: ["virus", "infector"],
            ThreatCategory.WORM: ["worm", "conficker"],
            ThreatCategory.ROOTKIT: ["rootkit", "bootkits"],
            ThreatCategory.BACKDOOR: ["backdoor", "shell", "c2", "command"],
            ThreatCategory.EXPLOIT: ["exploit", "cve", "vulnerability"],
            ThreatCategory.PACKED: ["packer", "upx", "themida", "vmprotect"],
            ThreatCategory.OBFUSCATED: ["obfuscated", "encoded", "crypter"],
            ThreatCategory.ADWARE: ["adware", "pup", "unwanted"],
            ThreatCategory.SPYWARE: ["spyware", "keylogger", "monitor"],
        }

        # Check rule name and tags
        for category, keywords in category_keywords.items():
            if any(keyword in rule_name for keyword in keywords):
                return category
            if any(keyword in tags for keyword in keywords):
                return category

        # Default to general malware
        return ThreatCategory.MALWARE

    def add_rule_file(self, file_path: str, namespace: str = None):
        """
        Add a single YARA rule file.

        Args:
            file_path: Path to YARA rule file
            namespace: Optional namespace for the rule
        """
        if not YARA_AVAILABLE:
            self.logger.error("Cannot add rule file - YARA not available")
            return

        try:
            rule_path = Path(file_path)
            if not rule_path.exists():
                self.logger.error(f"YARA rule file not found: {rule_path}")
                return

            namespace = namespace or rule_path.stem

            # Compile single rule
            single_rule = yara.compile(filepath=str(rule_path))

            # If we have existing rules, we need to recompile everything
            if self.compiled_rules:
                # This is a simplified approach - in practice, you might want
                # to maintain a registry of rule files and recompile all
                self.logger.info(f"Added rule file {rule_path} - reloading all rules")
                self.load_rules()
            else:
                self.compiled_rules = single_rule
                self.rule_files = [namespace]
                self.logger.info(f"Loaded YARA rule file: {rule_path}")

        except Exception as e:
            self.logger.error(f"Error adding YARA rule file {file_path}: {e}")

    def get_rule_info(self) -> Dict[str, Any]:
        """
        Get information about loaded rules.

        Returns:
            Dictionary with rule information
        """
        return {
            "available": YARA_AVAILABLE,
            "enabled": self.enabled,
            "rules_path": self.rules_path,
            "loaded_files": self.rule_files,
            "rules_count": len(self.rule_files),
            "timeout": self.scan_timeout,
        }

    def configure(self, config: Dict[str, Any]):
        """
        Configure YARA engine with settings.

        Args:
            config: Configuration dictionary
        """
        super().configure(config)

        yara_config = config.get("yara", {})

        if "timeout" in yara_config:
            self.scan_timeout = yara_config["timeout"]

        if "rules_path" in yara_config:
            new_rules_path = yara_config["rules_path"]
            if new_rules_path != self.rules_path:
                self.rules_path = new_rules_path
                self.load_rules()

        # Enable/disable based on config
        if "enabled" in yara_config:
            self.enabled = yara_config["enabled"] and YARA_AVAILABLE

    def get_supported_types(self) -> List[str]:
        """Get list of supported file types."""
        return [
            "Executable",
            "Binary",
            "Script",
            "Document",
            "Archive",
            "Any",  # YARA can scan any file type
        ]

    def get_required_data_size(self) -> int:
        """Get minimum bytes required for analysis."""
        return 0  # YARA can work with any amount of data
