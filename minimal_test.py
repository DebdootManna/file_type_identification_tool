#!/usr/bin/env python3
"""
Minimal test for the File Type Identification Tool.

This script tests core functionality without requiring optional dependencies.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent / "src"))


def test_imports():
    """Test if core modules can be imported."""
    try:
        from analyzers.base import AnalysisLevel, AnalysisResult
        from core.config import Config, get_config
        from core.file_reader import FileReader
        from core.signature_db import SignatureDatabase
        from output.formatter import OutputFormatter

        print("✓ Core modules imported successfully")
        return True
    except ImportError as e:
        print(f"✗ Import failed: {e}")
        return False


def test_config():
    """Test configuration loading."""
    try:
        from core.config import get_config

        config = get_config()
        print(
            f"✓ Configuration loaded (signature_bytes: {config.general.signature_bytes})"
        )
        return True
    except Exception as e:
        print(f"✗ Configuration test failed: {e}")
        return False


def test_signature_database():
    """Test signature database."""
    try:
        from core.signature_db import SignatureDatabase

        db = SignatureDatabase()

        # Test with PDF signature
        pdf_data = b"%PDF-1.4"
        matches = db.find_exact_matches(pdf_data)

        if matches and any("PDF" in match.file_type for match in matches):
            print("✓ Signature database working (PDF detected)")
            return True
        else:
            print("✗ Signature database not detecting PDF")
            return False
    except Exception as e:
        print(f"✗ Signature database test failed: {e}")
        return False


def test_magic_bytes_analyzer():
    """Test magic bytes analyzer without entropy dependency."""
    try:
        from analyzers.magic_bytes import MagicBytesAnalyzer
        from core.signature_db import SignatureDatabase

        db = SignatureDatabase()
        analyzer = MagicBytesAnalyzer(db)

        # Test PDF detection
        pdf_data = b"%PDF-1.4\ntest content"
        result = analyzer.analyze(pdf_data)

        if result.file_type and "PDF" in result.file_type:
            print(f"✓ Magic bytes analyzer working (detected: {result.file_type})")
            return True
        else:
            print("✗ Magic bytes analyzer failed to detect PDF")
            return False
    except Exception as e:
        print(f"✗ Magic bytes analyzer test failed: {e}")
        return False


def test_file_reader():
    """Test file reader."""
    try:
        from core.file_reader import FileReader

        # Create temporary test file
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as f:
            f.write(b"%PDF-1.4\ntest content")
            temp_path = f.name

        reader = FileReader()

        # Test validation
        validated_path = reader.validate_file(temp_path)

        # Test reading
        file_data = reader.read_file_complete(temp_path)

        # Cleanup
        os.unlink(temp_path)

        if file_data["file_info"]["extension"] == ".pdf":
            print("✓ File reader working")
            return True
        else:
            print("✗ File reader failed")
            return False
    except Exception as e:
        print(f"✗ File reader test failed: {e}")
        return False


def test_output_formatter():
    """Test output formatter."""
    try:
        from output.formatter import OutputFormatter

        formatter = OutputFormatter(use_colors=False)

        # Create sample result
        sample_result = {
            "file_path": "test.pdf",
            "success": True,
            "file_info": {"name": "test.pdf", "size": 1024, "extension": ".pdf"},
            "summary": {
                "identified_type": "PDF Document",
                "confidence": 0.9,
                "mime_type": "application/pdf",
                "category": "document",
            },
            "analyzer_results": {},
            "analysis_time": 0.1,
        }

        # Test text formatting
        text_output = formatter.format_text(sample_result)
        if "PDF Document" in text_output:
            print("✓ Output formatter working")
            return True
        else:
            print("✗ Output formatter failed")
            return False
    except Exception as e:
        print(f"✗ Output formatter test failed: {e}")
        return False


def test_cli_imports():
    """Test if CLI can be imported."""
    try:
        # Test just the imports from main
        import sys
        from pathlib import Path

        # These should work
        from analyzers.base import AnalysisLevel
        from core.config import get_config
        from output.formatter import OutputFormatter

        print("✓ CLI modules can be imported")
        return True
    except Exception as e:
        print(f"✗ CLI import test failed: {e}")
        return False


def create_sample_files():
    """Create sample files for testing."""
    print("\nCreating sample files for manual testing...")

    sample_dir = Path("samples")
    sample_dir.mkdir(exist_ok=True)

    files_created = []

    # PDF file
    pdf_content = (
        b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    )
    pdf_path = sample_dir / "sample.pdf"
    with open(pdf_path, "wb") as f:
        f.write(pdf_content)
    files_created.append(pdf_path)

    # PNG file
    png_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    png_path = sample_dir / "sample.png"
    with open(png_path, "wb") as f:
        f.write(png_content)
    files_created.append(png_path)

    # Text file
    text_content = b"Hello, World!\nThis is a sample text file for testing.\n"
    text_path = sample_dir / "sample.txt"
    with open(text_path, "wb") as f:
        f.write(text_content)
    files_created.append(text_path)

    # ZIP file
    zip_content = b"PK\x03\x04\x14\x00\x00\x00\x08\x00"
    zip_path = sample_dir / "sample.zip"
    with open(zip_path, "wb") as f:
        f.write(zip_content)
    files_created.append(zip_path)

    for file_path in files_created:
        print(f"  Created: {file_path}")

    return files_created


def main():
    """Run minimal tests."""
    print("File Type Identification Tool - Minimal Test")
    print("=" * 50)

    tests = [
        ("Module Imports", test_imports),
        ("Configuration", test_config),
        ("Signature Database", test_signature_database),
        ("Magic Bytes Analyzer", test_magic_bytes_analyzer),
        ("File Reader", test_file_reader),
        ("Output Formatter", test_output_formatter),
        ("CLI Imports", test_cli_imports),
    ]

    passed = 0
    total = len(tests)

    for test_name, test_func in tests:
        print(f"\nTesting {test_name}...")
        try:
            if test_func():
                passed += 1
            else:
                print("  Test failed!")
        except Exception as e:
            print(f"  Exception: {e}")

    print(f"\n{'=' * 50}")
    print(f"RESULTS: {passed}/{total} tests passed")

    if passed == total:
        print("🎉 All core functionality is working!")

        # Create sample files
        sample_files = create_sample_files()

        print(f"\nTo test the CLI, try:")
        print(f"  python3 src/main.py {sample_files[0]}")
        print(f"  python3 src/main.py samples/ --recursive")
        print(f"  python3 src/main.py {sample_files[0]} --output-format json")

        return 0
    else:
        print("❌ Some tests failed. Check error messages above.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
