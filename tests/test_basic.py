#!/usr/bin/env python3
"""
Basic tests for the File Type Identification Tool.

This module contains fundamental tests to verify core functionality
including magic byte detection, entropy calculation, and basic analysis.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyzers.base import AnalysisLevel, AnalysisResult
from analyzers.entropy import EntropyAnalyzer
from analyzers.magic_bytes import MagicBytesAnalyzer
from core.analyzer import AnalysisEngine
from core.config import Config, get_config
from core.file_reader import FileReader
from core.signature_db import SignatureDatabase
from output.formatter import OutputFormatter


class TestBasicFunctionality(unittest.TestCase):
    """Test basic tool functionality."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.test_files = {}

        # Create test files with known signatures
        self._create_test_files()

    def tearDown(self):
        """Clean up test fixtures."""
        import shutil

        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _create_test_files(self):
        """Create test files with known signatures."""
        # PDF file
        pdf_content = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
        pdf_path = Path(self.temp_dir) / "test.pdf"
        with open(pdf_path, "wb") as f:
            f.write(pdf_content)
        self.test_files["pdf"] = pdf_path

        # PNG file
        png_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        png_path = Path(self.temp_dir) / "test.png"
        with open(png_path, "wb") as f:
            f.write(png_content)
        self.test_files["png"] = png_path

        # ZIP file
        zip_content = b"PK\x03\x04\x14\x00\x00\x00\x08\x00"
        zip_path = Path(self.temp_dir) / "test.zip"
        with open(zip_path, "wb") as f:
            f.write(zip_content)
        self.test_files["zip"] = zip_path

        # Text file
        text_content = b"Hello, World!\nThis is a test file.\n"
        text_path = Path(self.temp_dir) / "test.txt"
        with open(text_path, "wb") as f:
            f.write(text_content)
        self.test_files["text"] = text_path

        # High entropy (encrypted-like) file
        import random

        random.seed(42)  # Reproducible randomness
        entropy_content = bytes([random.randint(0, 255) for _ in range(1024)])
        entropy_path = Path(self.temp_dir) / "encrypted.bin"
        with open(entropy_path, "wb") as f:
            f.write(entropy_content)
        self.test_files["entropy"] = entropy_path

    def test_config_loading(self):
        """Test configuration loading."""
        config = get_config()
        self.assertIsInstance(config, Config)
        self.assertGreater(config.general.signature_bytes, 0)
        self.assertIsInstance(config.analysis.hash_algorithms, list)

    def test_signature_database(self):
        """Test signature database functionality."""
        sig_db = SignatureDatabase()
        self.assertIsInstance(sig_db.signatures, dict)
        self.assertGreater(len(sig_db.signatures), 0)

        # Test signature matching
        pdf_data = b"%PDF-1.4"
        matches = sig_db.find_exact_matches(pdf_data)
        self.assertGreater(len(matches), 0)

        # Should match PDF
        pdf_match = next((m for m in matches if "PDF" in m.file_type), None)
        self.assertIsNotNone(pdf_match)

    def test_file_reader(self):
        """Test file reading functionality."""
        reader = FileReader()

        # Test with PDF file
        pdf_path = self.test_files["pdf"]

        # Validate file
        validated_path = reader.validate_file(pdf_path)
        self.assertEqual(validated_path, pdf_path)

        # Read file data
        file_data = reader.read_file_complete(pdf_path)
        self.assertIn("file_info", file_data)
        self.assertIn("signature_data", file_data)
        self.assertEqual(file_data["file_info"]["extension"], ".pdf")

    def test_magic_bytes_analyzer(self):
        """Test magic bytes analyzer."""
        sig_db = SignatureDatabase()
        analyzer = MagicBytesAnalyzer(sig_db)

        # Test PDF detection
        pdf_data = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
        self.assertTrue(analyzer.can_analyze(pdf_data))

        result = analyzer.analyze(pdf_data)
        self.assertIsInstance(result, AnalysisResult)
        self.assertIsNotNone(result.file_type)
        self.assertIn("PDF", result.file_type)

        # Test PNG detection
        png_data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        result = analyzer.analyze(png_data)
        self.assertIsNotNone(result.file_type)
        self.assertIn("PNG", result.file_type)

    def test_entropy_analyzer(self):
        """Test entropy analyzer."""
        analyzer = EntropyAnalyzer()

        # Test low entropy (text)
        text_data = b"Hello, World! " * 100
        self.assertTrue(analyzer.can_analyze(text_data))

        result = analyzer.analyze(text_data)
        self.assertIsInstance(result, AnalysisResult)
        self.assertIn("entropy", result.metadata)

        # Text should have relatively low entropy
        entropy = result.metadata["entropy"]
        self.assertLess(entropy, 5.0)

        # Test high entropy (random data)
        import random

        random.seed(42)
        random_data = bytes([random.randint(0, 255) for _ in range(1024)])

        result = analyzer.analyze(random_data)
        entropy = result.metadata["entropy"]
        self.assertGreater(entropy, 6.0)

    def test_analysis_engine(self):
        """Test the main analysis engine."""
        engine = AnalysisEngine()

        # Test PDF analysis
        pdf_path = self.test_files["pdf"]
        result = engine.analyze_file(pdf_path, AnalysisLevel.STANDARD)

        self.assertTrue(result["success"])
        self.assertIn("summary", result)
        self.assertIn("analyzer_results", result)

        summary = result["summary"]
        self.assertIsNotNone(summary.get("identified_type"))
        self.assertGreater(summary.get("confidence", 0), 0)

        # Test multiple file analysis
        file_paths = [self.test_files["pdf"], self.test_files["png"]]
        results = engine.analyze_multiple_files(file_paths)

        self.assertEqual(len(results), 2)
        for result in results:
            self.assertTrue(result["success"])

    def test_output_formatter(self):
        """Test output formatting."""
        formatter = OutputFormatter(use_colors=False)

        # Create a sample result
        sample_result = {
            "file_path": str(self.test_files["pdf"]),
            "success": True,
            "file_info": {"name": "test.pdf", "size": 100, "extension": ".pdf"},
            "summary": {
                "identified_type": "PDF Document",
                "confidence": 0.9,
                "mime_type": "application/pdf",
                "category": "document",
            },
            "analyzer_results": {
                "magic_bytes": {
                    "file_type": "PDF Document",
                    "confidence": 0.9,
                    "indicators": [],
                }
            },
            "analysis_time": 0.123,
        }

        # Test text formatting
        text_output = formatter.format_text(sample_result)
        self.assertIsInstance(text_output, str)
        self.assertIn("PDF Document", text_output)
        self.assertIn("90.0%", text_output)  # Confidence percentage

        # Test JSON formatting
        json_output = formatter.format_json(sample_result)
        self.assertIsInstance(json_output, str)

        import json

        parsed = json.loads(json_output)
        self.assertEqual(parsed["summary"]["identified_type"], "PDF Document")

    def test_end_to_end_analysis(self):
        """Test complete end-to-end analysis workflow."""
        engine = AnalysisEngine()
        formatter = OutputFormatter(use_colors=False)

        for file_type, file_path in self.test_files.items():
            with self.subTest(file_type=file_type):
                # Analyze file
                result = engine.analyze_file(file_path, AnalysisLevel.STANDARD)

                # Verify basic result structure
                self.assertTrue(result["success"])
                self.assertIn("summary", result)
                self.assertIn("file_info", result)

                # Format output
                text_output = formatter.format_text(result)
                self.assertIsInstance(text_output, str)
                self.assertGreater(len(text_output), 100)  # Non-trivial output

                # JSON output should be parseable
                json_output = formatter.format_json(result)
                import json

                json.loads(json_output)  # Should not raise exception

    def test_error_handling(self):
        """Test error handling for invalid inputs."""
        engine = AnalysisEngine()

        # Non-existent file
        result = engine.analyze_file("nonexistent_file.txt")
        self.assertFalse(result["success"])
        self.assertGreater(len(result["errors"]), 0)

    def test_confidence_scoring(self):
        """Test confidence scoring consistency."""
        sig_db = SignatureDatabase()
        analyzer = MagicBytesAnalyzer(sig_db)

        # Strong signature match should have high confidence
        pdf_data = b"%PDF-1.4" + b"\x00" * 100
        result = analyzer.analyze(pdf_data)
        self.assertGreater(result.confidence, 0.8)

        # Weak match should have lower confidence
        weak_data = b"Maybe PDF?" + b"\x00" * 100
        result = analyzer.analyze(weak_data)
        # Should either have no detection or low confidence
        if result.file_type:
            self.assertLess(result.confidence, 0.5)


class TestSpecificFormats(unittest.TestCase):
    """Test detection of specific file formats."""

    def test_common_formats(self):
        """Test detection of common file formats."""
        sig_db = SignatureDatabase()
        analyzer = MagicBytesAnalyzer(sig_db)

        test_cases = [
            (b"%PDF-1.4", "PDF"),
            (b"\x89PNG\r\n\x1a\n", "PNG"),
            (b"\xff\xd8\xff", "JPEG"),
            (b"GIF87a", "GIF"),
            (b"GIF89a", "GIF"),
            (b"PK\x03\x04", "ZIP"),
            (b"Rar!\x1a\x07\x00", "RAR"),
            (b"MZ", "Executable"),  # DOS header
        ]

        for signature, expected_type in test_cases:
            with self.subTest(signature=signature.hex(), expected=expected_type):
                result = analyzer.analyze(signature + b"\x00" * 100)
                self.assertIsNotNone(result.file_type)
                self.assertIn(expected_type.upper(), result.file_type.upper())


class TestPerformance(unittest.TestCase):
    """Test performance characteristics."""

    def test_analysis_speed(self):
        """Test that analysis completes in reasonable time."""
        import time

        engine = AnalysisEngine()

        # Create a moderately sized test file
        test_data = b"PDF-1.4\n" + b"A" * 10000
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(test_data)
            temp_path = f.name

        try:
            start_time = time.time()
            result = engine.analyze_file(temp_path, AnalysisLevel.STANDARD)
            end_time = time.time()

            analysis_time = end_time - start_time

            # Analysis should complete within reasonable time
            self.assertLess(analysis_time, 5.0)  # 5 seconds max
            self.assertTrue(result["success"])

        finally:
            os.unlink(temp_path)


if __name__ == "__main__":
    # Run tests with verbose output
    unittest.main(verbosity=2)
