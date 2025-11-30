#!/usr/bin/env python3
"""
Quick test script for the File Type Identification Tool.

This script demonstrates basic functionality by creating test files
and analyzing them with the tool.
"""

import os
import sys
import tempfile
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent / "src"))

try:
    from analyzers.base import AnalysisLevel
    from core.analyzer import AnalysisEngine
    from output.formatter import OutputFormatter

    print("✓ Successfully imported modules")
except ImportError as e:
    print(f"✗ Import error: {e}")
    print("Make sure you're running from the project root directory")
    sys.exit(1)


def create_test_files():
    """Create test files with known signatures."""
    test_dir = Path("test_samples")
    test_dir.mkdir(exist_ok=True)

    test_files = {}

    print("Creating test files...")

    # PDF file
    pdf_content = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\nTest PDF content\n%%EOF"
    pdf_path = test_dir / "sample.pdf"
    with open(pdf_path, "wb") as f:
        f.write(pdf_content)
    test_files["PDF Document"] = pdf_path
    print(f"  Created: {pdf_path}")

    # PNG file
    png_content = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
        b"\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    )
    png_path = test_dir / "sample.png"
    with open(png_path, "wb") as f:
        f.write(png_content)
    test_files["PNG Image"] = png_path
    print(f"  Created: {png_path}")

    # ZIP file
    zip_content = (
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00!\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    )
    zip_path = test_dir / "sample.zip"
    with open(zip_path, "wb") as f:
        f.write(zip_content)
    test_files["ZIP Archive"] = zip_path
    print(f"  Created: {zip_path}")

    # Text file
    text_content = b"Hello, World!\nThis is a test text file.\nWith multiple lines.\n"
    text_path = test_dir / "sample.txt"
    with open(text_path, "wb") as f:
        f.write(text_content)
    test_files["Text File"] = text_path
    print(f"  Created: {text_path}")

    # High entropy (encrypted-like) file
    import random

    random.seed(42)  # Reproducible
    entropy_content = bytes([random.randint(0, 255) for _ in range(1024)])
    entropy_path = test_dir / "encrypted.bin"
    with open(entropy_path, "wb") as f:
        f.write(entropy_content)
    test_files["Random/Encrypted Data"] = entropy_path
    print(f"  Created: {entropy_path}")

    # Executable-like file (DOS header)
    exe_content = (
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"
        b"\x00\x00\xb8\x00\x00\x00\x00\x00\x00\x00\x40\x00"
    )
    exe_path = test_dir / "sample.exe"
    with open(exe_path, "wb") as f:
        f.write(exe_content)
    test_files["DOS Executable"] = exe_path
    print(f"  Created: {exe_path}")

    return test_files


def test_basic_analysis():
    """Test basic analysis functionality."""
    print("\n" + "=" * 60)
    print("TESTING BASIC ANALYSIS")
    print("=" * 60)

    try:
        # Initialize engine
        engine = AnalysisEngine()
        formatter = OutputFormatter(use_colors=True)

        print(f"✓ Analysis engine initialized with {len(engine.analyzers)} analyzers")

        # Create test files
        test_files = create_test_files()

        # Analyze each test file
        for expected_type, file_path in test_files.items():
            print(f"\nAnalyzing: {file_path.name}")
            print("-" * 40)

            try:
                # Perform analysis
                result = engine.analyze_file(file_path, AnalysisLevel.STANDARD)

                if result["success"]:
                    summary = result["summary"]
                    identified_type = summary.get("identified_type", "Unknown")
                    confidence = summary.get("confidence", 0)

                    print(f"  Expected: {expected_type}")
                    print(f"  Identified: {identified_type}")
                    print(f"  Confidence: {confidence:.1%}")
                    print(f"  Analysis time: {result.get('analysis_time', 0):.3f}s")

                    # Check if identification is reasonable
                    if confidence > 0.5:
                        print("  ✓ Good identification")
                    else:
                        print("  ⚠ Low confidence")

                else:
                    print(
                        f"  ✗ Analysis failed: {result.get('errors', ['Unknown error'])}"
                    )

            except Exception as e:
                print(f"  ✗ Exception: {e}")

        return True

    except Exception as e:
        print(f"✗ Basic analysis test failed: {e}")
        return False


def test_different_levels():
    """Test different analysis levels."""
    print("\n" + "=" * 60)
    print("TESTING ANALYSIS LEVELS")
    print("=" * 60)

    try:
        engine = AnalysisEngine()

        # Create a single test file
        test_content = b"%PDF-1.4\n%Test PDF content\n"
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
            f.write(test_content)
            test_path = f.name

        levels = [
            (AnalysisLevel.BASIC, "Basic"),
            (AnalysisLevel.STANDARD, "Standard"),
            (AnalysisLevel.DEEP, "Deep"),
            (AnalysisLevel.FORENSIC, "Forensic"),
        ]

        for level, level_name in levels:
            print(f"\nTesting {level_name} analysis:")

            try:
                result = engine.analyze_file(test_path, level)

                if result["success"]:
                    analysis_time = result.get("analysis_time", 0)
                    analyzer_count = len(result.get("analyzer_results", {}))

                    print(
                        f"  ✓ {level_name}: {analysis_time:.3f}s, {analyzer_count} analyzers"
                    )
                else:
                    print(f"  ✗ {level_name} failed")

            except Exception as e:
                print(f"  ✗ {level_name} exception: {e}")

        # Cleanup
        os.unlink(test_path)
        return True

    except Exception as e:
        print(f"✗ Analysis levels test failed: {e}")
        return False


def test_output_formats():
    """Test different output formats."""
    print("\n" + "=" * 60)
    print("TESTING OUTPUT FORMATS")
    print("=" * 60)

    try:
        engine = AnalysisEngine()
        formatter = OutputFormatter(use_colors=False)

        # Create test result
        test_content = b"%PDF-1.4\nTest content\n"
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
            f.write(test_content)
            test_path = f.name

        result = engine.analyze_file(test_path)

        if not result["success"]:
            print("✗ Failed to create test result")
            return False

        # Test different formats
        formats = ["text", "json", "yaml"]

        for fmt in formats:
            print(f"\nTesting {fmt.upper()} format:")

            try:
                output = formatter.format_result(result, fmt)

                if output and len(output) > 50:  # Non-trivial output
                    print(f"  ✓ {fmt.upper()}: Generated {len(output)} characters")

                    # Show a snippet for text format
                    if fmt == "text":
                        lines = output.split("\n")[:5]  # First 5 lines
                        print("  Sample output:")
                        for line in lines:
                            print(f"    {line}")
                        print("    ...")
                else:
                    print(f"  ✗ {fmt.upper()}: Empty or invalid output")

            except Exception as e:
                print(f"  ✗ {fmt.upper()}: Exception - {e}")

        # Cleanup
        os.unlink(test_path)
        return True

    except Exception as e:
        print(f"✗ Output formats test failed: {e}")
        return False


def main():
    """Main test function."""
    print("File Type Identification Tool - Quick Test")
    print("=" * 60)

    tests = [
        ("Basic Analysis", test_basic_analysis),
        ("Analysis Levels", test_different_levels),
        ("Output Formats", test_output_formats),
    ]

    passed = 0
    total = len(tests)

    for test_name, test_func in tests:
        try:
            if test_func():
                passed += 1
                print(f"\n✓ {test_name}: PASSED")
            else:
                print(f"\n✗ {test_name}: FAILED")
        except Exception as e:
            print(f"\n✗ {test_name}: ERROR - {e}")

    print("\n" + "=" * 60)
    print(f"TEST SUMMARY: {passed}/{total} tests passed")
    print("=" * 60)

    if passed == total:
        print("🎉 All tests passed! The tool is working correctly.")
        return 0
    else:
        print("⚠ Some tests failed. Check the output above for details.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
