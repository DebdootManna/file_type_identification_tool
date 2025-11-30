#!/usr/bin/env python3
"""
Minimal CLI test for the File Type Identification Tool.

This script tests the command line interface with basic functionality.
"""

import os
import subprocess
import sys
from pathlib import Path


def test_cli_basic():
    """Test basic CLI functionality."""
    print("Testing CLI basic functionality...")

    # Test help
    try:
        result = subprocess.run(
            [sys.executable, "src/main.py", "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0 and "File Type Identification Tool" in result.stdout:
            print("  ✓ Help command works")
            return True
        else:
            print(f"  ✗ Help command failed: {result.stderr}")
            return False
    except Exception as e:
        print(f"  ✗ Help command exception: {e}")
        return False


def test_cli_file_analysis():
    """Test CLI file analysis."""
    print("Testing CLI file analysis...")

    # Use sample file created by simple_test.py
    sample_file = "samples/sample.pdf"

    if not Path(sample_file).exists():
        print(f"  ✗ Sample file not found: {sample_file}")
        print("  Run simple_test.py first to create sample files")
        return False

    try:
        result = subprocess.run(
            [sys.executable, "src/main.py", sample_file],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0:
            output = result.stdout
            if "PDF" in output and "Document" in output:
                print("  ✓ PDF file correctly identified")
                return True
            else:
                print(f"  ✗ Unexpected output: {output[:100]}...")
                return False
        else:
            print(f"  ✗ Analysis failed: {result.stderr}")
            return False
    except Exception as e:
        print(f"  ✗ Analysis exception: {e}")
        return False


def test_cli_json_output():
    """Test CLI JSON output."""
    print("Testing CLI JSON output...")

    sample_file = "samples/sample.pdf"

    if not Path(sample_file).exists():
        print(f"  ✗ Sample file not found: {sample_file}")
        return False

    try:
        result = subprocess.run(
            [sys.executable, "src/main.py", sample_file, "--output-format", "json"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0:
            try:
                import json

                data = json.loads(result.stdout)

                if "summary" in data and "identified_type" in data["summary"]:
                    print("  ✓ JSON output works")
                    return True
                else:
                    print("  ✗ JSON missing expected fields")
                    return False
            except json.JSONDecodeError:
                print("  ✗ Invalid JSON output")
                return False
        else:
            print(f"  ✗ JSON output failed: {result.stderr}")
            return False
    except Exception as e:
        print(f"  ✗ JSON test exception: {e}")
        return False


def test_cli_multiple_files():
    """Test CLI with multiple files."""
    print("Testing CLI with multiple files...")

    sample_files = ["samples/sample.pdf", "samples/sample.txt"]
    existing_files = [f for f in sample_files if Path(f).exists()]

    if len(existing_files) < 2:
        print("  ✗ Not enough sample files found")
        return False

    try:
        result = subprocess.run(
            [sys.executable, "src/main.py"] + existing_files,
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0:
            output = result.stdout
            if "PDF" in output or "Text" in output:
                print("  ✓ Multiple file analysis works")
                return True
            else:
                print("  ✗ Multiple file analysis unexpected output")
                return False
        else:
            print(f"  ✗ Multiple file analysis failed: {result.stderr}")
            return False
    except Exception as e:
        print(f"  ✗ Multiple files exception: {e}")
        return False


def main():
    """Run CLI tests."""
    print("File Type Identification Tool - CLI Test")
    print("=" * 50)

    # Change to project directory
    os.chdir(Path(__file__).parent)

    tests = [
        ("CLI Help", test_cli_basic),
        ("File Analysis", test_cli_file_analysis),
        ("JSON Output", test_cli_json_output),
        ("Multiple Files", test_cli_multiple_files),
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

    print(f"\n{'=' * 50}")
    print(f"CLI TESTS: {passed}/{total} passed")
    print("=" * 50)

    if passed == total:
        print("🎉 CLI is working correctly!")
        print("\nTry these commands:")
        print("  python3 src/main.py samples/sample.pdf")
        print("  python3 src/main.py samples/ --recursive")
        print("  python3 src/main.py samples/sample.pdf --output-format json")
        return 0
    else:
        print("❌ Some CLI tests failed.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
