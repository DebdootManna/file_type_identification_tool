"""
Main analyzer engine for the file type identification tool.

This module coordinates all analysis components and provides the primary
interface for file type identification and analysis.
"""

import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .config import get_config
from .file_reader import FileReader, FileReaderError
from .signature_db import SignatureDatabase


class AnalysisEngine:
    """Main analysis engine that coordinates all analyzers."""

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize analysis engine.

        Args:
            config_path: Path to configuration file
        """
        self.config = get_config(config_path)
        self.logger = logging.getLogger(__name__)
        self.file_reader = FileReader()

        # Initialize signature database
        self.signature_db = SignatureDatabase()

        # Initialize analyzers
        self.analyzers = []
        self._load_analyzers()

        # Analysis statistics
        self.stats = {
            "files_analyzed": 0,
            "total_analysis_time": 0.0,
            "successful_identifications": 0,
            "failed_analyses": 0,
        }

    def _load_analyzers(self):
        """Load and configure all analyzers."""
        from ..analyzers.entropy import EntropyAnalyzer
        from ..analyzers.magic_bytes import MagicBytesAnalyzer
        from ..analyzers.ml_analyzer import MLAnalyzer
        from ..security.obfuscation import ObfuscationDetector
        from ..security.yara_engine import YaraEngine

        # Load core analyzers
        self.analyzers = [
            MagicBytesAnalyzer(self.signature_db),
            EntropyAnalyzer(),
            MLAnalyzer(self.config.ml.model_path),
        ]

        # Load security analyzers if enabled
        if self.config.security.detect_obfuscation:
            self.analyzers.append(ObfuscationDetector())
        
        if self.config.yara.enabled:
            self.analyzers.append(YaraEngine(self.config.yara.rules_path))

        # Sort by priority (highest first)
        self.analyzers.sort(key=lambda x: x.priority, reverse=True)

        # Configure analyzers
        for analyzer in self.analyzers:
            analyzer.configure(self.config.to_dict())

        self.logger.info(f"Loaded {len(self.analyzers)} analyzers")

    def add_analyzer(self, analyzer):
        """
        Add a custom analyzer.

        Args:
            analyzer: Analyzer to add
        """
        from ..analyzers.base import BaseAnalyzer
        if not isinstance(analyzer, BaseAnalyzer):
            raise ValueError("Analyzer must inherit from BaseAnalyzer")

        self.analyzers.append(analyzer)
        analyzer.configure(self.config.to_dict())

        # Re-sort by priority
        self.analyzers.sort(key=lambda x: x.priority, reverse=True)

        self.logger.info(f"Added analyzer: {analyzer.name}")

    def remove_analyzer(self, name: str) -> bool:
        """
        Remove an analyzer by name.

        Args:
            name: Name of analyzer to remove

        Returns:
            True if analyzer was removed
        """
        for i, analyzer in enumerate(self.analyzers):
            if analyzer.name == name:
                removed = self.analyzers.pop(i)
                self.logger.info(f"Removed analyzer: {removed.name}")
                return True
        return False

    def analyze_file(
        self,
        file_path: Union[str, Path],
        analysis_level=None,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Analyze a file and return comprehensive results.

        Args:
            file_path: Path to file to analyze
            analysis_level: Depth of analysis to perform
            **kwargs: Additional analysis parameters

        Returns:
            Complete analysis results
        """
        from ..analyzers.base import AnalysisLevel
        if analysis_level is None:
            analysis_level = AnalysisLevel.STANDARD
        
        start_time = time.time()
        file_path = Path(file_path)

        analysis_result = {
            "file_path": str(file_path),
            "analysis_level": analysis_level.value,
            "timestamp": time.time(),
            "success": False,
            "file_info": {},
            "analyzer_results": {},
            "summary": {},
            "errors": [],
            "warnings": [],
        }

        try:
            # Read and validate file
            self.logger.info(f"Analyzing file: {file_path}")
            file_data = self.file_reader.read_file_complete(file_path)
            analysis_result["file_info"] = file_data["file_info"]

            # Run analyzers
            analyzer_results = self._run_analyzers(
                file_data["signature_data"], str(file_path), analysis_level, **kwargs
            )
            analysis_result["analyzer_results"] = analyzer_results

            # Combine results
            combined_result = self._combine_results(analyzer_results, file_data)
            analysis_result["summary"] = combined_result

            # Add file metadata
            analysis_result["metadata"] = {
                "hashes": file_data.get("hashes", {}),
                "is_text": file_data.get("is_text", False),
                "encoding": file_data.get("encoding", "unknown"),
                "is_locked": file_data.get("is_locked", False),
            }

            # Mark as successful
            analysis_result["success"] = True
            self.stats["successful_identifications"] += 1

        except FileReaderError as e:
            error_msg = f"File reading error: {str(e)}"
            self.logger.error(error_msg)
            analysis_result["errors"].append(error_msg)
            self.stats["failed_analyses"] += 1

        except Exception as e:
            error_msg = f"Analysis error: {str(e)}"
            self.logger.error(error_msg, exc_info=True)
            analysis_result["errors"].append(error_msg)
            self.stats["failed_analyses"] += 1

        finally:
            # Update statistics
            analysis_time = time.time() - start_time
            self.stats["files_analyzed"] += 1
            self.stats["total_analysis_time"] += analysis_time

            analysis_result["analysis_time"] = analysis_time

            self.logger.info(
                f"Analysis completed in {analysis_time:.3f}s "
                f"(success: {analysis_result['success']})"
            )

        return analysis_result

    def _run_analyzers(
        self, file_data: bytes, file_path: str, analysis_level: AnalysisLevel, **kwargs
    ) -> Dict[str, Dict[str, Any]]:
        """
        Run all applicable analyzers on the file data.

        Args:
            file_data: Raw file data
            file_path: File path
            analysis_level: Analysis depth
            **kwargs: Additional parameters

        Returns:
            Dictionary of analyzer results
        """
        results = {}

        for analyzer in self.analyzers:
            if not analyzer.enabled:
                continue

            try:
                # Check if analyzer can process this file
                if not analyzer.can_analyze(file_data, file_path):
                    self.logger.debug(f"Skipping {analyzer.name} - cannot analyze file")
                    continue

                # Check data size requirements
                required_size = analyzer.get_required_data_size()
                if required_size > 0 and len(file_data) < required_size:
                    self.logger.debug(
                        f"Skipping {analyzer.name} - insufficient data "
                        f"({len(file_data)} < {required_size})"
                    )
                    continue

                # Run analysis
                self.logger.debug(f"Running analyzer: {analyzer.name}")
                start_time = time.time()

                result = analyzer.analyze(
                    file_data, file_path, analysis_level, **kwargs
                )

                analysis_time = time.time() - start_time

                # Add timing information
                result.metadata["analysis_time"] = analysis_time

                # Store result
                results[analyzer.name] = result.to_dict()

                # Log analysis
                analyzer.log_analysis(file_path, result)

                self.logger.debug(
                    f"Analyzer {analyzer.name} completed in {analysis_time:.3f}s"
                )

            except Exception as e:
                error_msg = f"Analyzer {analyzer.name} failed: {str(e)}"
                self.logger.error(error_msg, exc_info=True)

                # Create error result
                error_result = AnalysisResult(analyzer.name)
                error_result.add_error(error_msg)
                results[analyzer.name] = error_result.to_dict()

        return results

    def _combine_results(
        self, analyzer_results: Dict[str, Dict[str, Any]], file_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Combine results from all analyzers into final assessment.

        Args:
            analyzer_results: Results from all analyzers
            file_data: Original file data

        Returns:
            Combined analysis summary
        """
        combined = {
            "identified_type": None,
            "mime_type": None,
            "confidence": 0.0,
            "category": None,
            "overall_threat_level": 0,
            "risk_score": 0.0,
            "indicators": [],
            "all_detections": [],
            "consensus": {},
            "metadata": {},
            "warnings": [],
            "errors": [],
        }

        # Collect all detections
        detections = []
        all_indicators = []
        all_metadata = {}
        all_warnings = []
        all_errors = []
        
        max_threat_level = 0
        total_risk_score = 0.0
        security_analyzer_count = 0

        for analyzer_name, result in analyzer_results.items():
            # Check for security metrics
            if "overall_threat_level" in result:
                max_threat_level = max(max_threat_level, result["overall_threat_level"])
                total_risk_score += result.get("risk_score", 0.0)
                security_analyzer_count += 1

            if result.get("file_type"):
                detections.append(
                    {
                        "analyzer": analyzer_name,
                        "file_type": result["file_type"],
                        "mime_type": result.get("mime_type"),
                        "confidence": result.get("confidence", 0.0),
                        "metadata": result.get("metadata", {}),
                    }
                )

            # Collect indicators
            all_indicators.extend(result.get("indicators", []))

            # Merge metadata
            if result.get("metadata"):
                all_metadata[analyzer_name] = result["metadata"]

            # Collect warnings and errors
            all_warnings.extend(result.get("warnings", []))
            all_errors.extend(result.get("errors", []))

        combined["all_detections"] = detections
        combined["indicators"] = all_indicators
        combined["metadata"] = all_metadata
        combined["warnings"] = list(set(all_warnings))  # Remove duplicates
        combined["errors"] = list(set(all_errors))
        
        combined["overall_threat_level"] = max_threat_level
        if security_analyzer_count > 0:
            combined["risk_score"] = total_risk_score / security_analyzer_count

        # Determine consensus
        if detections:
            consensus = self._calculate_consensus(detections)
            combined.update(consensus)
        else:
            # No detections - try to provide basic classification
            combined.update(self._fallback_classification(file_data))

        return combined

    def _calculate_consensus(self, detections: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Calculate consensus from multiple detections.

        Args:
            detections: List of analyzer detections

        Returns:
            Consensus result
        """
        if not detections:
            return {}

        # Sort by confidence
        detections.sort(key=lambda x: x["confidence"], reverse=True)

        # Use highest confidence detection as primary
        primary = detections[0]

        # Check for consensus among top detections
        consensus_threshold = 0.1  # Allow 0.1 confidence difference for consensus
        top_confidence = primary["confidence"]
        consensus_detections = [
            d
            for d in detections
            if abs(d["confidence"] - top_confidence) <= consensus_threshold
        ]

        # Count votes for file types
        type_votes = {}
        for detection in consensus_detections:
            file_type = detection["file_type"]
            if file_type not in type_votes:
                type_votes[file_type] = []
            type_votes[file_type].append(detection)

        # Determine final result
        if len(type_votes) == 1:
            # Clear consensus
            consensus_strength = "strong"
            final_confidence = primary["confidence"]
        elif len(consensus_detections) > 1:
            # Some consensus
            consensus_strength = "moderate"
            final_confidence = primary["confidence"] * 0.8  # Reduce confidence
        else:
            # No consensus
            consensus_strength = "weak"
            final_confidence = primary["confidence"] * 0.6

        # Extract category from primary detection
        category = self._extract_category(primary["file_type"])

        return {
            "identified_type": primary["file_type"],
            "mime_type": primary.get("mime_type"),
            "confidence": final_confidence,
            "category": category,
            "consensus": {
                "strength": consensus_strength,
                "agreeing_analyzers": len(consensus_detections),
                "total_analyzers": len(detections),
                "alternative_types": [
                    d["file_type"]
                    for d in detections[1:]
                    if d["file_type"] != primary["file_type"]
                ][:3],  # Top 3 alternatives
            },
        }

    def _extract_category(self, file_type: str) -> str:
        """
        Extract category from file type.

        Args:
            file_type: Identified file type

        Returns:
            Category string
        """
        # Look up in signature database
        type_info = self.signature_db.get_type_info(file_type)
        if type_info:
            return type_info.get("category", "unknown")

        # Fallback to simple categorization
        file_type_lower = file_type.lower()

        if any(word in file_type_lower for word in ["text", "script", "code"]):
            return "text"
        elif any(word in file_type_lower for word in ["image", "picture", "photo"]):
            return "image"
        elif any(word in file_type_lower for word in ["video", "movie", "film"]):
            return "video"
        elif any(word in file_type_lower for word in ["audio", "music", "sound"]):
            return "audio"
        elif any(word in file_type_lower for word in ["archive", "zip", "compressed"]):
            return "archive"
        elif any(
            word in file_type_lower for word in ["executable", "binary", "program"]
        ):
            return "executable"
        elif any(word in file_type_lower for word in ["document", "pdf", "doc"]):
            return "document"
        elif any(word in file_type_lower for word in ["database", "db", "sqlite"]):
            return "database"
        else:
            return "unknown"

    def _fallback_classification(self, file_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Provide fallback classification when no analyzer detects the type.

        Args:
            file_data: File data dictionary

        Returns:
            Fallback classification
        """
        fallback = {
            "identified_type": "Unknown",
            "mime_type": "application/octet-stream",
            "confidence": 0.1,
            "category": "unknown",
            "consensus": {
                "strength": "none",
                "agreeing_analyzers": 0,
                "total_analyzers": len(self.analyzers),
                "alternative_types": [],
            },
        }

        # Use basic heuristics
        if file_data.get("is_text", False):
            fallback.update(
                {
                    "identified_type": "Text File",
                    "mime_type": "text/plain",
                    "confidence": 0.3,
                    "category": "text",
                }
            )
        elif file_data["file_info"]["size"] == 0:
            fallback.update(
                {
                    "identified_type": "Empty File",
                    "confidence": 0.9,
                    "category": "empty",
                }
            )

        return fallback

    def analyze_multiple_files(
        self,
        file_paths: List[Union[str, Path]],
        analysis_level=None,
        **kwargs,
    ) -> List[Dict[str, Any]]:
        """
        Analyze multiple files.

        Args:
            file_paths: List of file paths to analyze
            analysis_level: Analysis depth
            **kwargs: Additional parameters

        Returns:
            List of analysis results
        """
        from ..analyzers.base import AnalysisLevel
        if analysis_level is None:
            analysis_level = AnalysisLevel.STANDARD

        results = []

        self.logger.info(f"Analyzing {len(file_paths)} files")

        for i, file_path in enumerate(file_paths, 1):
            self.logger.info(f"Processing file {i}/{len(file_paths)}: {file_path}")

            try:
                result = self.analyze_file(file_path, analysis_level, **kwargs)
                results.append(result)
            except Exception as e:
                self.logger.error(f"Failed to analyze {file_path}: {e}")
                results.append(
                    {
                        "file_path": str(file_path),
                        "success": False,
                        "errors": [str(e)],
                    }
                )

        return results

    def get_supported_types(self) -> Dict[str, List[str]]:
        """
        Get all supported file types from all analyzers.

        Returns:
            Dictionary of analyzer -> supported types
        """
        supported = {}

        for analyzer in self.analyzers:
            supported[analyzer.name] = analyzer.get_supported_types()

        return supported

    def get_analyzer_info(self) -> List[Dict[str, Any]]:
        """
        Get information about all loaded analyzers.

        Returns:
            List of analyzer information
        """
        info = []

        for analyzer in self.analyzers:
            info.append(
                {
                    "name": analyzer.name,
                    "description": analyzer.description,
                    "priority": analyzer.priority,
                    "enabled": analyzer.enabled,
                    "required_data_size": analyzer.get_required_data_size(),
                    "supported_types": analyzer.get_supported_types(),
                }
            )

        return info

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get analysis engine statistics.

        Returns:
            Statistics dictionary
        """
        stats = self.stats.copy()

        # Calculate derived statistics
        if stats["files_analyzed"] > 0:
            stats["average_analysis_time"] = (
                stats["total_analysis_time"] / stats["files_analyzed"]
            )
            stats["success_rate"] = (
                stats["successful_identifications"] / stats["files_analyzed"]
            )
        else:
            stats["average_analysis_time"] = 0.0
            stats["success_rate"] = 0.0

        # Add analyzer information
        stats["active_analyzers"] = len([a for a in self.analyzers if a.enabled])
        stats["total_analyzers"] = len(self.analyzers)

        return stats

    def reset_statistics(self):
        """Reset analysis statistics."""
        self.stats = {
            "files_analyzed": 0,
            "total_analysis_time": 0.0,
            "successful_identifications": 0,
            "failed_analyses": 0,
        }

        self.logger.info("Analysis statistics reset")

    def configure_analyzer(self, name: str, config: Dict[str, Any]) -> bool:
        """
        Configure a specific analyzer.

        Args:
            name: Analyzer name
            config: Configuration dictionary

        Returns:
            True if analyzer was found and configured
        """
        for analyzer in self.analyzers:
            if analyzer.name == name:
                analyzer.configure(config)
                self.logger.info(f"Configured analyzer: {name}")
                return True

        self.logger.warning(f"Analyzer not found: {name}")
        return False

    def reload_signature_database(self):
        """Reload the signature database."""
        self.signature_db.reload_database()

        # Update magic bytes analyzer with new database
        for analyzer in self.analyzers:
            if hasattr(analyzer, "signature_db"):
                analyzer.signature_db = self.signature_db

        self.logger.info("Signature database reloaded")

    def __str__(self):
        """String representation of analysis engine."""
        return f"AnalysisEngine({len(self.analyzers)} analyzers)"

    def __repr__(self):
        """Detailed string representation."""
        return (
            f"<AnalysisEngine: {len(self.analyzers)} analyzers, "
            f"{self.stats['files_analyzed']} files analyzed>"
        )
