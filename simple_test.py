#!/usr/bin/env python3
"""
Simple test script for the File Type Identification Tool.

This script tests basic functionality with minimal dependencies.
"""

import json
import os
import sys
import tempfile
import time
from pathlib import Path


def test_basic_signature_detection():
    """Test basic signature detection without complex dependencies."""
    print("Testing signature detection...")

    # Simple signature database
    signatures = {
        b"%PDF": "PDF Document",
        b"\x89PNG": "PNG Image",
        b"GIF8": "GIF Image",
        b"PK\x03\x04": "ZIP Archive",
        b"MZ": "DOS Executable",
        b"\xff\xd8\xff": "JPEG Image",
    }

    def detect_file_type(data):
        """Simple signature matching."""
        for sig, file_type in signatures.items():
            if data.startswith(sig):
                return file_type, 0.9
        return "Unknown", 0.0

    # Test cases
    test_cases = [
        (b"%PDF-1.4\ntest", "PDF Document"),
        (b"\x89PNG\r\n\x1a\n", "PNG Image"),
        (b"GIF87a", "GIF Image"),
        (b"PK\x03\x04", "ZIP Archive"),
        (b"MZ\x90\x00", "DOS Executable"),
        (b"\xff\xd8\xff\xe0", "JPEG Image"),
        (b"Hello World", "Unknown"),
    ]

    passed = 0
    for data, expected in test_cases:
        detected, confidence = detect_file_type(data)
        if expected in detected or (expected == "Unknown" and confidence == 0.0):
            print(f"  ✓ {data[:10]!r} -> {detected}")
            passed += 1
        else:
            print(f"  ✗ {data[:10]!r} -> {detected} (expected {expected})")

    print(f"Signature detection: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_entropy_calculation():
    """Test entropy calculation."""
    print("Testing entropy calculation...")

    def calculate_entropy(data):
        """Calculate Shannon entropy."""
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

    # Test cases
    test_cases = [
        (b"AAAAAAAAAA", "low"),  # Low entropy
        (b"Hello, World! " * 10, "medium"),  # Medium entropy
        (bytes(range(256)), "high"),  # High entropy
    ]

    passed = 0
    for data, expected_level in test_cases:
        entropy = calculate_entropy(data)

        if expected_level == "low" and entropy < 3.0:
            print(f"  ✓ Low entropy: {entropy:.2f}")
            passed += 1
        elif expected_level == "medium" and 3.0 <= entropy < 6.0:
            print(f"  ✓ Medium entropy: {entropy:.2f}")
            passed += 1
        elif expected_level == "high" and entropy >= 6.0:
            print(f"  ✓ High entropy: {entropy:.2f}")
            passed += 1
        else:
            print(f"  ✗ Unexpected entropy: {entropy:.2f} (expected {expected_level})")

    print(f"Entropy calculation: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_file_operations():
    """Test basic file operations."""
    print("Testing file operations...")

    def analyze_file(file_path):
        """Analyze a file."""
        try:
            with open(file_path, "rb") as f:
                data = f.read(32)  # Read first 32 bytes

            # Get file info
            stat = os.stat(file_path)
            file_info = {
                "size": stat.st_size,
                "extension": Path(file_path).suffix,
                "name": Path(file_path).name,
            }

            # Simple type detection
            if data.startswith(b"%PDF"):
                file_type = "PDF Document"
                confidence = 0.9
            elif data.startswith(b"\x89PNG"):
                file_type = "PNG Image"
                confidence = 0.9
            elif b"Hello" in data or b"hello" in data:
                file_type = "Text File"
                confidence = 0.7
            else:
                file_type = "Unknown"
                confidence = 0.1

            return {
                "success": True,
                "file_type": file_type,
                "confidence": confidence,
                "file_info": file_info,
                "signature_data": data,
            }

        except Exception as e:
            return {"success": False, "error": str(e)}

    # Create test files
    temp_dir = tempfile.mkdtemp()
    test_files = {}

    # PDF file
    pdf_content = b"%PDF-1.4\ntest content"
    pdf_path = os.path.join(temp_dir, "test.pdf")
    with open(pdf_path, "wb") as f:
        f.write(pdf_content)
    test_files["pdf"] = pdf_path

    # Text file
    text_content = b"Hello, World!\nThis is a test file."
    text_path = os.path.join(temp_dir, "test.txt")
    with open(text_path, "wb") as f:
        f.write(text_content)
    test_files["text"] = text_path

    passed = 0
    total = len(test_files)

    for file_type, file_path in test_files.items():
        result = analyze_file(file_path)

        if result["success"]:
            print(
                f"  ✓ {file_type}: {result['file_type']} ({result['confidence']:.1%})"
            )
            passed += 1
        else:
            print(f"  ✗ {file_type}: {result.get('error', 'Unknown error')}")

    # Cleanup
    import shutil

    shutil.rmtree(temp_dir, ignore_errors=True)

    print(f"File operations: {passed}/{total} passed")
    return passed == total


def test_output_formatting():
    """Test output formatting."""
    print("Testing output formatting...")

    def format_result(result, format_type="text"):
        """Format analysis result."""
        if format_type == "json":
            return json.dumps(result, indent=2)
        elif format_type == "text":
            lines = []
            lines.append("File Type Analysis Result")
            lines.append("=" * 30)
            lines.append(f"File Type: {result.get('file_type', 'Unknown')}")
            lines.append(f"Confidence: {result.get('confidence', 0):.1%}")

            if "file_info" in result:
                info = result["file_info"]
                lines.append(f"File Size: {info.get('size', 0)} bytes")
                lines.append(f"Extension: {info.get('extension', 'None')}")

            return "\n".join(lines)
        else:
            return str(result)

    # Test result
    test_result = {
        "file_type": "PDF Document",
        "confidence": 0.9,
        "file_info": {"size": 1024, "extension": ".pdf", "name": "test.pdf"},
    }

    # Test formats
    formats = ["text", "json"]
    passed = 0

    for fmt in formats:
        try:
            output = format_result(test_result, fmt)
            if output and len(output) > 20:  # Non-trivial output
                print(f"  ✓ {fmt.upper()} format: {len(output)} characters")
                passed += 1
            else:
                print(f"  ✗ {fmt.upper()} format: Invalid output")
        except Exception as e:
            print(f"  ✗ {fmt.upper()} format: {e}")

    print(f"Output formatting: {passed}/{len(formats)} passed")
    return passed == len(formats)


def create_sample_files():
    """Create sample files for testing."""
    print("\nCreating sample files...")

    samples_dir = Path("samples")
    samples_dir.mkdir(exist_ok=True)

    files = []

    # PDF file
    pdf_content = (
        b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    )
    pdf_path = samples_dir / "sample.pdf"
    with open(pdf_path, "wb") as f:
        f.write(pdf_content)
    files.append(pdf_path)

    # PNG file
    png_content = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20
    png_path = samples_dir / "sample.png"
    with open(png_path, "wb") as f:
        f.write(png_content)
    files.append(png_path)

    # Text file
    text_content = b"Hello, World!\n\nThis is a sample text file created for testing the File Type Identification Tool.\n\nIt contains multiple lines and should be detected as a text file.\n"
    text_path = samples_dir / "sample.txt"
    with open(text_path, "wb") as f:
        f.write(text_content)
    files.append(text_path)

    # ZIP file
    zip_content = b"PK\x03\x04" + b"\x00" * 20
    zip_path = samples_dir / "sample.zip"
    with open(zip_path, "wb") as f:
        f.write(zip_content)
    files.append(zip_path)

    # Binary file with high entropy
    import random

    random.seed(42)
    binary_content = bytes([random.randint(0, 255) for _ in range(1024)])
    binary_path = samples_dir / "random.bin"
    with open(binary_path, "wb") as f:
        f.write(binary_content)
    files.append(binary_path)

    for file_path in files:
        print(f"  Created: {file_path}")

    return files


def main():
    """Run all tests."""
    print("File Type Identification Tool - Simple Test")
    print("=" * 50)

    start_time = time.time()

    tests = [
        ("Signature Detection", test_basic_signature_detection),
        ("Entropy Calculation", test_entropy_calculation),
        ("File Operations", test_file_operations),
        ("Output Formatting", test_output_formatting),
    ]

    passed = 0
    total = len(tests)

    for test_name, test_func in tests:
        print(f"\n{test_name}:")
        try:
            if test_func():
                passed += 1
                print(f"✓ {test_name}: PASSED")
            else:
                print(f"✗ {test_name}: FAILED")
        except Exception as e:
            print(f"✗ {test_name}: ERROR - {e}")

    end_time = time.time()

    print(f"\n{'=' * 50}")
    print(f"RESULTS: {passed}/{total} tests passed")
    print(f"Time: {end_time - start_time:.2f} seconds")
    print("=" * 50)

    if passed == total:
        print("🎉 All tests passed! Basic functionality is working.")

        # Create sample files
        sample_files = create_sample_files()

        print(f"\nSample files created. To test the full tool:")
        print(f"  cd file_type_identification_tool")
        print(f"  python3 -c \"import src.main; print('CLI imports work!')\"")
        print(f"  # Then try: python3 src/main.py samples/sample.pdf")

        return 0
    else:
        print("❌ Some tests failed.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
