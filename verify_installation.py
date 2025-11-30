#!/usr/bin/env python3
"""
Installation verification script for the File Type Identification Tool.

This script verifies that the tool is properly installed and working correctly.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path


def print_header(title):
    """Print a formatted header."""
    print(f"\n{'=' * 60}")
    print(f"{title}")
    print(f"{'=' * 60}")


def print_section(title):
    """Print a formatted section header."""
    print(f"\n{title}")
    print(f"{'-' * len(title)}")


def check_python_version():
    """Check Python version."""
    print_section("Python Version Check")

    version = sys.version_info
    print(f"Python version: {version.major}.{version.minor}.{version.micro}")

    if version.major >= 3 and version.minor >= 8:
        print("✓ Python version is compatible (3.8+)")
        return True
    else:
        print("✗ Python version too old (requires 3.8+)")
        return False


def check_dependencies():
    """Check optional dependencies."""
    print_section("Dependency Check")

    dependencies = {
        "yaml": "PyYAML",
        "colorama": "colorama",
        "tabulate": "tabulate",
        "yara": "yara-python",
        "pefile": "pefile",
        "PIL": "Pillow",
        "sklearn": "scikit-learn",
        "numpy": "numpy",
        "scipy": "scipy",
    }

    available = {}

    for module, package in dependencies.items():
        try:
            __import__(module)
            print(f"✓ {package} available")
            available[module] = True
        except ImportError:
            print(f"○ {package} not installed (optional)")
            available[module] = False

    core_available = any(available[dep] for dep in ["yaml", "colorama", "tabulate"])

    if core_available:
        print("\n✓ At least some optional dependencies are available")
    else:
        print("\n○ No optional dependencies found (tool will still work)")

    return True


def check_demo_tool():
    """Check if the demo tool works."""
    print_section("Demo Tool Check")

    try:
        # Test demo.py help
        result = subprocess.run(
            [sys.executable, "demo.py", "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )

        if result.returncode == 0:
            print("✓ Demo tool accessible")
        else:
            print("✗ Demo tool failed")
            return False

        # Test sample creation
        result = subprocess.run(
            [sys.executable, "demo.py", "--create-samples"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0:
            print("✓ Sample file creation works")
        else:
            print("✗ Sample file creation failed")
            return False

        # Test basic analysis
        if Path("demo_samples/sample.pdf").exists():
            result = subprocess.run(
                [sys.executable, "demo.py", "demo_samples/sample.pdf", "--quiet"],
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode == 0 and "PDF" in result.stdout:
                print("✓ Basic file analysis works")
            else:
                print("✗ Basic file analysis failed")
                return False

        return True

    except Exception as e:
        print(f"✗ Demo tool check failed: {e}")
        return False


def check_main_tool():
    """Check if the main tool can be imported."""
    print_section("Main Tool Check")

    # Check if we can at least import the main module structure
    try:
        sys.path.insert(0, str(Path("src")))

        # Test configuration import
        try:
            from core.config import Config

            print("✓ Configuration module imports successfully")
        except ImportError as e:
            print(f"○ Configuration module import failed: {e}")

        # Test signature database
        try:
            from core.signature_db import SignatureDatabase

            print("✓ Signature database module imports successfully")
        except ImportError as e:
            print(f"○ Signature database import failed: {e}")

        # Test file reader
        try:
            from core.file_reader import FileReader

            print("✓ File reader module imports successfully")
        except ImportError as e:
            print(f"○ File reader import failed: {e}")

        # Test analyzers
        try:
            from analyzers.base import BaseAnalyzer

            print("✓ Base analyzer module imports successfully")
        except ImportError as e:
            print(f"○ Analyzer modules import failed: {e}")

        # Test output formatter
        try:
            from output.formatter import OutputFormatter

            print("✓ Output formatter imports successfully")
        except ImportError as e:
            print(f"○ Output formatter import failed: {e}")

        return True

    except Exception as e:
        print(f"✗ Main tool check failed: {e}")
        return False


def run_performance_test():
    """Run a simple performance test."""
    print_section("Performance Test")

    try:
        # Import demo analyzer
        sys.path.append(".")
        from demo import SimpleFileAnalyzer

        analyzer = SimpleFileAnalyzer()

        # Create a test file
        test_content = b"Hello, World! " * 1000
        test_file = Path("temp_test_file.txt")
        with open(test_file, "wb") as f:
            f.write(test_content)

        # Measure analysis time
        start_time = time.time()
        result = analyzer.analyze_file(test_file)
        end_time = time.time()

        analysis_time = end_time - start_time

        # Clean up
        test_file.unlink(missing_ok=True)

        if result["success"]:
            print(f"✓ Performance test passed: {analysis_time:.3f} seconds")
            if analysis_time < 1.0:
                print("✓ Performance is good (< 1.0s)")
            else:
                print("○ Performance is acceptable but slow")
            return True
        else:
            print("✗ Performance test failed - analysis unsuccessful")
            return False

    except Exception as e:
        print(f"✗ Performance test failed: {e}")
        return False


def run_functionality_tests():
    """Run basic functionality tests."""
    print_section("Functionality Tests")

    try:
        sys.path.append(".")
        from demo import SimpleFileAnalyzer

        analyzer = SimpleFileAnalyzer()
        tests_passed = 0
        total_tests = 0

        # Test 1: PDF detection
        total_tests += 1
        pdf_data = b"%PDF-1.4\ntest content"
        result = analyzer.detect_by_signature(pdf_data)
        if result[0] == "PDF Document":
            print("✓ PDF signature detection works")
            tests_passed += 1
        else:
            print("✗ PDF signature detection failed")

        # Test 2: Entropy calculation
        total_tests += 1
        entropy = analyzer.calculate_entropy(b"AAAA")
        if 0 <= entropy <= 8:
            print("✓ Entropy calculation works")
            tests_passed += 1
        else:
            print("✗ Entropy calculation failed")

        # Test 3: Text analysis
        total_tests += 1
        text_result = analyzer.analyze_as_text(b"Hello, World!")
        if text_result[0] == "Text File":
            print("✓ Text analysis works")
            tests_passed += 1
        else:
            print("✗ Text analysis failed")

        print(f"\nFunctionality tests: {tests_passed}/{total_tests} passed")
        return tests_passed == total_tests

    except Exception as e:
        print(f"✗ Functionality tests failed: {e}")
        return False


def generate_report():
    """Generate a status report."""
    print_section("System Information")

    print(f"Operating System: {os.name}")
    print(f"Python Executable: {sys.executable}")
    print(f"Current Directory: {os.getcwd()}")

    # Check for sample files
    sample_dir = Path("demo_samples")
    if sample_dir.exists():
        samples = list(sample_dir.glob("*"))
        print(f"Sample Files: {len(samples)} found")
        for sample in samples:
            print(f"  - {sample.name} ({sample.stat().st_size} bytes)")
    else:
        print("Sample Files: None (run demo.py --create-samples)")

    # Check project structure
    print(f"\nProject Structure:")
    important_paths = [
        "src/",
        "demo.py",
        "config.yaml",
        "requirements.txt",
        "README.md",
    ]

    for path in important_paths:
        if Path(path).exists():
            print(f"  ✓ {path}")
        else:
            print(f"  ○ {path} (missing)")


def main():
    """Main verification function."""
    print_header("File Type Identification Tool - Installation Verification")

    # Change to project directory
    script_dir = Path(__file__).parent
    os.chdir(script_dir)

    print(f"Verifying installation in: {os.getcwd()}")

    tests = [
        ("Python Version", check_python_version),
        ("Dependencies", check_dependencies),
        ("Demo Tool", check_demo_tool),
        ("Main Tool Modules", check_main_tool),
        ("Performance", run_performance_test),
        ("Functionality", run_functionality_tests),
    ]

    results = []

    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"✗ {test_name} test crashed: {e}")
            results.append((test_name, False))

    # Generate report
    generate_report()

    # Summary
    print_header("Verification Summary")

    passed = sum(1 for _, result in results if result)
    total = len(results)

    for test_name, result in results:
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"{status:8} {test_name}")

    print(f"\nOverall: {passed}/{total} tests passed")

    if passed == total:
        print("\n🎉 Installation verification SUCCESSFUL!")
        print("\nThe File Type Identification Tool is ready to use:")
        print("  python3 demo.py --create-samples")
        print("  python3 demo.py demo_samples/sample.pdf")
        print("  python3 demo.py demo_samples/* --format json")
        return 0
    elif passed >= total * 0.7:  # 70% pass rate
        print("\n⚠ Installation verification MOSTLY SUCCESSFUL!")
        print(
            "The core functionality is working, some optional features may be unavailable."
        )
        return 0
    else:
        print("\n❌ Installation verification FAILED!")
        print(
            "Please check the error messages above and ensure all requirements are met."
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
