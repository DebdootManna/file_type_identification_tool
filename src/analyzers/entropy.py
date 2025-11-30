"""
Entropy analyzer for the file type identification tool.

This module implements statistical analysis including Shannon entropy calculation,
byte distribution analysis, and pattern detection for file type identification.
"""

import logging
import math
import statistics
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

# numpy import removed to avoid dependency requirement
from .base import AnalysisLevel, AnalysisResult, HeuristicAnalyzer


class EntropyAnalyzer(HeuristicAnalyzer):
    """Analyzer for entropy and statistical analysis of file data."""

    def __init__(self):
        """Initialize entropy analyzer."""
        super().__init__(
            name="entropy",
            description="Shannon entropy and statistical analysis",
            priority=80,  # High priority for basic statistics
        )

        # Entropy thresholds for different file types
        self.entropy_thresholds = {
            "text": (0.0, 5.0),
            "executable": (5.0, 7.0),
            "compressed": (7.0, 8.0),
            "encrypted": (7.5, 8.0),
            "random": (7.8, 8.0),
        }

        # Common byte patterns for different file types
        self.pattern_signatures = {
            "text_file": {"null_bytes": 0.0, "printable_ratio": 0.8, "entropy": 4.5},
            "binary_file": {
                "null_bytes": 0.05,
                "printable_ratio": 0.4,
                "entropy": 6.0,
            },
            "compressed": {"entropy": 7.2, "uniform_distribution": 0.8},
            "encrypted": {"entropy": 7.8, "uniform_distribution": 0.9},
            "image_file": {"entropy": 6.5, "structured_patterns": True},
            "executable": {
                "entropy": 6.2,
                "null_bytes": 0.02,
                "structured_patterns": True,
            },
        }

    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """
        Check if analyzer can process the file.

        Args:
            file_data: Raw file data
            file_path: Optional file path

        Returns:
            True if data is available for analysis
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
        Analyze file entropy and statistical properties.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Depth of analysis
            **kwargs: Additional parameters

        Returns:
            AnalysisResult with entropy analysis
        """
        result = AnalysisResult(self.name)

        try:
            # Calculate basic entropy
            entropy = self.calculate_entropy(file_data)
            result.metadata["entropy"] = entropy

            # Analyze byte distribution
            distribution = self.analyze_byte_distribution(file_data)
            result.metadata["byte_distribution"] = distribution

            # Classify based on entropy
            entropy_classification = self._classify_by_entropy(entropy)
            if entropy_classification:
                result.set_file_type(
                    entropy_classification["type"],
                    entropy_classification.get("mime_type"),
                    entropy_classification["confidence"],
                )

            # Add entropy-based indicators
            self._add_entropy_indicators(result, entropy, distribution)

            # Perform detailed analysis based on level
            if analysis_level in [AnalysisLevel.DEEP, AnalysisLevel.FORENSIC]:
                self._deep_statistical_analysis(file_data, result)

            # Security analysis for forensic level
            if analysis_level == AnalysisLevel.FORENSIC:
                self._forensic_entropy_analysis(file_data, result)

        except Exception as e:
            self.logger.error(f"Error in entropy analysis: {e}")
            result.add_error(f"Entropy analysis failed: {str(e)}")

        return result

    def _classify_by_entropy(self, entropy: float) -> Optional[Dict[str, Any]]:
        """
        Classify file type based on entropy value.

        Args:
            entropy: Shannon entropy value

        Returns:
            Classification result or None
        """
        classifications = []

        for file_type, (min_entropy, max_entropy) in self.entropy_thresholds.items():
            if min_entropy <= entropy <= max_entropy:
                # Calculate confidence based on how well it fits the range
                range_size = max_entropy - min_entropy
                distance_from_center = abs(entropy - (min_entropy + max_entropy) / 2)
                confidence = max(0.1, 1.0 - (distance_from_center / (range_size / 2)))

                classifications.append(
                    {
                        "type": f"{file_type.title()} Data",
                        "confidence": confidence
                        * 0.7,  # Scale down entropy-only confidence
                        "entropy_range": (min_entropy, max_entropy),
                        "actual_entropy": entropy,
                    }
                )

        # Return best classification
        if classifications:
            return max(classifications, key=lambda x: x["confidence"])

        return None

    def _add_entropy_indicators(
        self, result: AnalysisResult, entropy: float, distribution: Dict[str, Any]
    ):
        """
        Add entropy-based indicators to result.

        Args:
            result: Analysis result to update
            entropy: Calculated entropy
            distribution: Byte distribution analysis
        """
        # Entropy level indicators
        if entropy < 2.0:
            result.add_indicator(
                "very_low_entropy",
                0.8,
                {
                    "entropy": entropy,
                    "indication": "Highly structured or repetitive data",
                },
            )
        elif entropy > 7.5:
            result.add_indicator(
                "very_high_entropy",
                0.8,
                {
                    "entropy": entropy,
                    "indication": "Encrypted, compressed, or random data",
                },
            )

        # Distribution patterns
        if distribution["null_byte_ratio"] > 0.1:
            result.add_indicator(
                "high_null_bytes",
                0.6,
                {
                    "null_ratio": distribution["null_byte_ratio"],
                    "indication": "Binary file or structured data",
                },
            )

        if distribution["printable_ascii_ratio"] > 0.8:
            result.add_indicator(
                "high_ascii_content",
                0.7,
                {
                    "ascii_ratio": distribution["printable_ascii_ratio"],
                    "indication": "Text-based file",
                },
            )

        # Uniformity indicators
        uniformity = self._calculate_uniformity(distribution["byte_distribution"])
        if uniformity > 0.8:
            result.add_indicator(
                "uniform_distribution",
                0.6,
                {
                    "uniformity": uniformity,
                    "indication": "Compressed or encrypted data",
                },
            )

    def _deep_statistical_analysis(self, file_data: bytes, result: AnalysisResult):
        """
        Perform detailed statistical analysis.

        Args:
            file_data: Raw file data
            result: Analysis result to update
        """
        # Chunk-based entropy analysis
        chunk_entropies = self._analyze_entropy_chunks(file_data)
        result.metadata["chunk_analysis"] = chunk_entropies

        # Pattern analysis
        patterns = self._detect_patterns(file_data)
        result.metadata["patterns"] = patterns

        # Compression ratio estimation
        compression_ratio = self._estimate_compression_ratio(file_data)
        result.metadata["estimated_compression_ratio"] = compression_ratio

        # N-gram analysis
        ngrams = self._analyze_ngrams(file_data)
        result.metadata["ngram_analysis"] = ngrams

        # Periodicity detection
        periodicity = self._detect_periodicity(file_data)
        if periodicity:
            result.metadata["periodicity"] = periodicity
            result.add_indicator(
                "periodic_patterns",
                0.6,
                {"periods": periodicity, "indication": "Structured or repeated data"},
            )

    def _forensic_entropy_analysis(self, file_data: bytes, result: AnalysisResult):
        """
        Perform forensic-level entropy analysis.

        Args:
            file_data: Raw file data
            result: Analysis result to update
        """
        # Detect anomalous entropy regions
        anomalies = self._detect_entropy_anomalies(file_data)
        if anomalies:
            result.metadata["entropy_anomalies"] = anomalies
            result.add_indicator(
                "entropy_anomalies",
                0.8,
                {
                    "anomaly_count": len(anomalies),
                    "indication": "Possible embedded or hidden data",
                },
            )

        # Steganography indicators
        stego_indicators = self._analyze_steganography_indicators(file_data)
        result.metadata["steganography_indicators"] = stego_indicators

        # Encryption strength estimation
        if result.metadata.get("entropy", 0) > 7.0:
            encryption_analysis = self._analyze_encryption_strength(file_data)
            result.metadata["encryption_analysis"] = encryption_analysis

    def _analyze_entropy_chunks(
        self, file_data: bytes, chunk_size: int = 1024
    ) -> Dict[str, Any]:
        """
        Analyze entropy across file chunks.

        Args:
            file_data: Raw file data
            chunk_size: Size of each chunk

        Returns:
            Chunk entropy analysis
        """
        chunks = [
            file_data[i : i + chunk_size] for i in range(0, len(file_data), chunk_size)
        ]

        entropies = [self.calculate_entropy(chunk) for chunk in chunks if chunk]

        if not entropies:
            return {}

        return {
            "chunk_count": len(entropies),
            "min_entropy": min(entropies),
            "max_entropy": max(entropies),
            "mean_entropy": statistics.mean(entropies),
            "median_entropy": statistics.median(entropies),
            "entropy_variance": statistics.variance(entropies)
            if len(entropies) > 1
            else 0,
            "entropy_distribution": self._categorize_entropies(entropies),
        }

    def _categorize_entropies(self, entropies: List[float]) -> Dict[str, int]:
        """Categorize entropy values into ranges."""
        categories = {
            "very_low": 0,  # 0-2
            "low": 0,  # 2-4
            "medium": 0,  # 4-6
            "high": 0,  # 6-7.5
            "very_high": 0,  # 7.5-8
        }

        for entropy in entropies:
            if entropy < 2:
                categories["very_low"] += 1
            elif entropy < 4:
                categories["low"] += 1
            elif entropy < 6:
                categories["medium"] += 1
            elif entropy < 7.5:
                categories["high"] += 1
            else:
                categories["very_high"] += 1

        return categories

    def _detect_patterns(
        self, file_data: bytes, max_pattern_size: int = 16
    ) -> Dict[str, Any]:
        """
        Detect repeating patterns in data.

        Args:
            file_data: Raw file data
            max_pattern_size: Maximum pattern size to detect

        Returns:
            Pattern analysis results
        """
        patterns = {}
        sample_size = min(len(file_data), 8192)  # Analyze first 8KB
        sample = file_data[:sample_size]

        for pattern_size in range(2, min(max_pattern_size + 1, sample_size // 4)):
            pattern_counts = Counter()

            for i in range(len(sample) - pattern_size + 1):
                pattern = sample[i : i + pattern_size]
                pattern_counts[pattern] += 1

            # Find most common patterns
            common_patterns = [
                (pattern.hex(), count)
                for pattern, count in pattern_counts.most_common(5)
                if count > 2
            ]

            if common_patterns:
                patterns[f"size_{pattern_size}"] = common_patterns

        return patterns

    def _estimate_compression_ratio(self, file_data: bytes) -> float:
        """
        Estimate potential compression ratio.

        Args:
            file_data: Raw file data

        Returns:
            Estimated compression ratio
        """
        try:
            import zlib

            # Try compressing a sample
            sample_size = min(len(file_data), 8192)
            sample = file_data[:sample_size]

            compressed = zlib.compress(sample, level=6)
            ratio = len(compressed) / len(sample)

            return ratio
        except Exception:
            return 1.0  # No compression possible

    def _analyze_ngrams(self, file_data: bytes, n: int = 2) -> Dict[str, Any]:
        """
        Analyze n-gram distribution.

        Args:
            file_data: Raw file data
            n: N-gram size

        Returns:
            N-gram analysis results
        """
        if len(file_data) < n:
            return {}

        sample_size = min(len(file_data), 4096)
        sample = file_data[:sample_size]

        ngrams = Counter()
        for i in range(len(sample) - n + 1):
            ngram = sample[i : i + n]
            ngrams[ngram] += 1

        total_ngrams = len(sample) - n + 1
        if total_ngrams == 0:
            return {}

        # Calculate n-gram entropy
        ngram_entropy = 0.0
        for count in ngrams.values():
            probability = count / total_ngrams
            if probability > 0:
                ngram_entropy -= probability * math.log2(probability)

        return {
            "ngram_size": n,
            "unique_ngrams": len(ngrams),
            "total_ngrams": total_ngrams,
            "ngram_entropy": ngram_entropy,
            "most_common": [(ng.hex(), count) for ng, count in ngrams.most_common(10)],
        }

    def _detect_periodicity(self, file_data: bytes) -> Optional[Dict[str, Any]]:
        """
        Detect periodic patterns in data.

        Args:
            file_data: Raw file data

        Returns:
            Periodicity analysis or None
        """
        if len(file_data) < 512:
            return None

        # Analyze first 2KB for performance
        sample = file_data[:2048]
        periods = []

        # Check for common periods
        for period in [2, 4, 8, 16, 32, 64, 128, 256, 512]:
            if len(sample) < period * 4:  # Need at least 4 repetitions
                continue

            # Check if data repeats with this period
            matches = 0
            comparisons = 0

            for i in range(len(sample) - period):
                if i + period < len(sample):
                    if sample[i] == sample[i + period]:
                        matches += 1
                    comparisons += 1

            if comparisons > 0:
                match_ratio = matches / comparisons
                if match_ratio > 0.8:  # 80% similarity
                    periods.append({"period": period, "similarity": match_ratio})

        return {"detected_periods": periods} if periods else None

    def _detect_entropy_anomalies(
        self, file_data: bytes, window_size: int = 1024
    ) -> List[Dict[str, Any]]:
        """
        Detect entropy anomalies in file data.

        Args:
            file_data: Raw file data
            window_size: Size of analysis window

        Returns:
            List of entropy anomalies
        """
        if len(file_data) < window_size * 2:
            return []

        # Calculate entropy for sliding windows
        entropies = []
        positions = []

        for i in range(0, len(file_data) - window_size, window_size // 2):
            window = file_data[i : i + window_size]
            entropy = self.calculate_entropy(window)
            entropies.append(entropy)
            positions.append(i)

        if len(entropies) < 3:
            return []

        # Calculate mean and standard deviation
        mean_entropy = statistics.mean(entropies)
        std_entropy = statistics.stdev(entropies) if len(entropies) > 1 else 0

        # Find anomalies (more than 2 standard deviations from mean)
        anomalies = []
        threshold = 2 * std_entropy

        for i, (entropy, position) in enumerate(zip(entropies, positions)):
            deviation = abs(entropy - mean_entropy)
            if deviation > threshold and std_entropy > 0:
                anomalies.append(
                    {
                        "position": position,
                        "entropy": entropy,
                        "mean_entropy": mean_entropy,
                        "deviation": deviation,
                        "anomaly_type": "high" if entropy > mean_entropy else "low",
                    }
                )

        return anomalies

    def _analyze_steganography_indicators(self, file_data: bytes) -> Dict[str, Any]:
        """
        Analyze indicators of steganography.

        Args:
            file_data: Raw file data

        Returns:
            Steganography indicators
        """
        indicators = {}

        # LSB analysis for images (simplified)
        if len(file_data) > 1024:
            lsb_entropy = self._analyze_lsb_entropy(file_data)
            indicators["lsb_entropy"] = lsb_entropy

        # File size vs expected size analysis
        entropy = self.calculate_entropy(file_data)
        expected_size = self._estimate_expected_size(file_data, entropy)
        if expected_size:
            size_ratio = len(file_data) / expected_size
            indicators["size_anomaly"] = {
                "actual_size": len(file_data),
                "expected_size": expected_size,
                "ratio": size_ratio,
                "suspicious": size_ratio > 1.2 or size_ratio < 0.8,
            }

        return indicators

    def _analyze_lsb_entropy(self, file_data: bytes) -> float:
        """
        Analyze entropy of least significant bits.

        Args:
            file_data: Raw file data

        Returns:
            LSB entropy value
        """
        # Extract LSBs
        lsbs = bytes([byte & 1 for byte in file_data[:1024]])
        return self.calculate_entropy(lsbs) if lsbs else 0.0

    def _estimate_expected_size(
        self, file_data: bytes, entropy: float
    ) -> Optional[int]:
        """
        Estimate expected file size based on entropy.

        Args:
            file_data: Raw file data
            entropy: Calculated entropy

        Returns:
            Expected file size or None
        """
        # Simple heuristic based on entropy
        if entropy < 4:  # Text-like
            # Text files typically compress to 30-50% of original
            return int(len(file_data) * 0.6)
        elif entropy > 7:  # Already compressed/encrypted
            # Should not compress much
            return int(len(file_data) * 0.95)
        else:  # Binary data
            # Moderate compression expected
            return int(len(file_data) * 0.8)

    def _analyze_encryption_strength(self, file_data: bytes) -> Dict[str, Any]:
        """
        Analyze encryption strength indicators.

        Args:
            file_data: Raw file data

        Returns:
            Encryption analysis
        """
        analysis = {}

        # Chi-squared test for randomness
        chi_squared = self._chi_squared_test(file_data)
        analysis["chi_squared"] = chi_squared

        # Kolmogorov-Smirnov test for uniformity
        ks_statistic = self._ks_uniformity_test(file_data)
        analysis["ks_uniformity"] = ks_statistic

        # Estimate encryption strength
        entropy = self.calculate_entropy(file_data)
        if entropy > 7.9:
            analysis["strength_estimate"] = "strong"
        elif entropy > 7.5:
            analysis["strength_estimate"] = "moderate"
        else:
            analysis["strength_estimate"] = "weak_or_not_encrypted"

        return analysis

    def _chi_squared_test(self, file_data: bytes, sample_size: int = 1024) -> float:
        """
        Perform chi-squared test for randomness.

        Args:
            file_data: Raw file data
            sample_size: Size of sample to test

        Returns:
            Chi-squared statistic
        """
        sample = file_data[:sample_size]
        if not sample:
            return 0.0

        # Expected frequency for uniform distribution
        expected = len(sample) / 256

        # Calculate chi-squared
        counts = Counter(sample)
        chi_squared = 0.0

        for i in range(256):
            observed = counts.get(i, 0)
            chi_squared += ((observed - expected) ** 2) / expected

        return chi_squared

    def _ks_uniformity_test(self, file_data: bytes, sample_size: int = 1024) -> float:
        """
        Kolmogorov-Smirnov test for uniformity.

        Args:
            file_data: Raw file data
            sample_size: Size of sample to test

        Returns:
            KS test statistic
        """
        sample = file_data[:sample_size]
        if not sample:
            return 0.0

        # Normalize to [0,1]
        normalized = [b / 255.0 for b in sample]
        normalized.sort()

        # Compare with uniform distribution
        n = len(normalized)
        max_diff = 0.0

        for i, value in enumerate(normalized):
            empirical_cdf = (i + 1) / n
            theoretical_cdf = value
            diff = abs(empirical_cdf - theoretical_cdf)
            max_diff = max(max_diff, diff)

        return max_diff

    def _calculate_uniformity(self, byte_distribution: Dict[int, int]) -> float:
        """
        Calculate how uniform the byte distribution is.

        Args:
            byte_distribution: Dictionary of byte -> count

        Returns:
            Uniformity score (0-1)
        """
        if not byte_distribution:
            return 0.0

        values = list(byte_distribution.values())
        if not values:
            return 0.0

        # Calculate coefficient of variation
        mean_count = statistics.mean(values)
        if mean_count == 0:
            return 0.0

        std_count = statistics.stdev(values) if len(values) > 1 else 0
        cv = std_count / mean_count

        # Convert to uniformity score (lower CV = higher uniformity)
        uniformity = 1.0 / (1.0 + cv)
        return uniformity

    def get_supported_types(self) -> List[str]:
        """Get list of supported analysis types."""
        return [
            "Text Data",
            "Binary Data",
            "Compressed Data",
            "Encrypted Data",
            "Random Data",
        ]

    def get_required_data_size(self) -> int:
        """Get minimum bytes required for analysis."""
        return 256  # Need reasonable sample for entropy calculation
