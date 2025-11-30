#!/usr/bin/env python3
"""
Demonstration script for the File Type Identification Tool.

This script demonstrates the core functionality of the file type identification
tool by implementing a simplified version that showcases the main features.
"""

import hashlib
import json
import math
import os
import stat
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path


class SimpleFileAnalyzer:
    """Simple file analyzer demonstrating core functionality."""

    def __init__(self):
        """Initialize the analyzer with signature database."""
        self.signatures = {
            # Magic byte signatures for common file types
            b"%PDF": {
                "type": "PDF Document",
                "category": "document",
                "mime": "application/pdf",
            },
            b"\x89PNG\r\n\x1a\n": {
                "type": "PNG Image",
                "category": "image",
                "mime": "image/png",
            },
            b"\xff\xd8\xff": {
                "type": "JPEG Image",
                "category": "image",
                "mime": "image/jpeg",
            },
            b"GIF87a": {"type": "GIF Image", "category": "image", "mime": "image/gif"},
            b"GIF89a": {"type": "GIF Image", "category": "image", "mime": "image/gif"},
            b"PK\x03\x04": {
                "type": "ZIP Archive",
                "category": "archive",
                "mime": "application/zip",
            },
            b"Rar!\x1a\x07\x00": {
                "type": "RAR Archive",
                "category": "archive",
                "mime": "application/x-rar",
            },
            b"7z\xbc\xaf'\x1c": {
                "type": "7-Zip Archive",
                "category": "archive",
                "mime": "application/x-7z-compressed",
            },
            b"MZ": {
                "type": "Executable",
                "category": "executable",
                "mime": "application/x-executable",
            },
            b"\x7fELF": {
                "type": "ELF Executable",
                "category": "executable",
                "mime": "application/x-executable",
            },
            b"<?xml": {
                "type": "XML Document",
                "category": "text",
                "mime": "application/xml",
            },
            b"<html": {
                "type": "HTML Document",
                "category": "text",
                "mime": "text/html",
            },
            b"<!DOCTYPE html": {
                "type": "HTML Document",
                "category": "text",
                "mime": "text/html",
            },
            b"\xd0\xcf\x11\xe0": {
                "type": "OLE Document",
                "category": "document",
                "mime": "application/msword",
            },
            b"SQLite format 3": {
                "type": "SQLite Database",
                "category": "database",
                "mime": "application/x-sqlite3",
            },
        }

        # Text patterns for script detection
        self.text_patterns = {
            "python": [b"#!/usr/bin/python", b"import ", b"def ", b"class "],
            "bash": [b"#!/bin/bash", b"#!/bin/sh", b"echo ", b"export "],
            "javascript": [b"function ", b"var ", b"let ", b"const "],
            "json": [b'{"', b'":', b"null", b"true", b"false"],
            "xml": [b"<xml", b"<?xml", b"<root", b"</"],
        }

    def calculate_entropy(self, data):
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        counts = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def calculate_hashes(self, file_path):
        """Calculate file hashes."""
        hashes = {}
        try:
            with open(file_path, "rb") as f:
                data = f.read()
                hashes["md5"] = hashlib.md5(data).hexdigest()
                hashes["sha1"] = hashlib.sha1(data).hexdigest()
                hashes["sha256"] = hashlib.sha256(data).hexdigest()
        except Exception:
            pass
        return hashes

    def detect_by_signature(self, data):
        """Detect file type by magic bytes."""
        data_lower = data.lower()

        # Check exact signatures
        for signature, info in self.signatures.items():
            if data.startswith(signature) or data_lower.startswith(signature.lower()):
                return info["type"], info["category"], info["mime"], 0.95

        # Check for text patterns
        for script_type, patterns in self.text_patterns.items():
            matches = sum(1 for pattern in patterns if pattern in data_lower)
            if matches >= 2:  # Need at least 2 pattern matches
                return f"{script_type.title()} Script", "text", "text/plain", 0.8

        return None, None, None, 0.0

    def analyze_as_text(self, data):
        """Analyze data as text file."""
        try:
            # Try to decode as text
            text = data.decode("utf-8", errors="ignore")

            # Calculate text characteristics
            printable_ratio = (
                sum(c.isprintable() or c.isspace() for c in text) / len(text)
                if text
                else 0
            )

            if printable_ratio > 0.8:
                # Looks like text
                lines = text.count("\n")
                words = len(text.split())

                # Check for specific text formats
                if text.strip().startswith("{") and text.strip().endswith("}"):
                    try:
                        json.loads(text)
                        return "JSON Document", "data", "application/json", 0.9
                    except:
                        pass

                if (
                    "<" in text
                    and ">" in text
                    and any(tag in text.lower() for tag in ["<html", "<xml", "<root"])
                ):
                    if "<html" in text.lower():
                        return "HTML Document", "text", "text/html", 0.9
                    else:
                        return "XML Document", "text", "application/xml", 0.8

                return "Text File", "text", "text/plain", 0.7

        except:
            pass

        return None, None, None, 0.0

    def classify_by_entropy(self, entropy):
        """Classify file based on entropy."""
        if entropy < 2.0:
            return "Low Entropy Data", "data", "application/octet-stream", 0.3
        elif entropy < 4.0:
            return "Text-like Data", "text", "text/plain", 0.4
        elif entropy < 6.0:
            return "Mixed Data", "data", "application/octet-stream", 0.3
        elif entropy < 7.5:
            return "Binary Data", "data", "application/octet-stream", 0.4
        else:
            return (
                "High Entropy Data (Encrypted/Compressed)",
                "data",
                "application/octet-stream",
                0.6,
            )

    def analyze_file(self, file_path):
        """Analyze a single file."""
        start_time = time.time()

        try:
            # Get file information
            file_stat = os.stat(file_path)
            file_info = {
                "path": str(file_path),
                "name": Path(file_path).name,
                "size": file_stat.st_size,
                "extension": Path(file_path).suffix.lower(),
                "modified": file_stat.st_mtime,
                "permissions": stat.filemode(file_stat.st_mode),
            }

            # Read file data (first 8KB for analysis)
            with open(file_path, "rb") as f:
                data = f.read(8192)

            if not data:
                return {
                    "success": False,
                    "error": "Empty file",
                    "file_info": file_info,
                    "analysis_time": time.time() - start_time,
                }

            # Calculate entropy
            entropy = self.calculate_entropy(data)

            # Try signature detection first
            file_type, category, mime_type, confidence = self.detect_by_signature(data)

            # If no signature match, try text analysis
            if not file_type:
                file_type, category, mime_type, confidence = self.analyze_as_text(data)

            # If still no match, classify by entropy
            if not file_type:
                file_type, category, mime_type, confidence = self.classify_by_entropy(
                    entropy
                )

            # Calculate hashes for security analysis
            hashes = self.calculate_hashes(file_path)

            # Analyze byte distribution
            byte_counts = Counter(data)
            null_bytes = byte_counts.get(0, 0)
            printable_bytes = sum(byte_counts.get(i, 0) for i in range(32, 127))

            analysis_time = time.time() - start_time

            # Security indicators
            security_indicators = []

            if entropy > 7.5:
                security_indicators.append(
                    {
                        "type": "High Entropy",
                        "severity": "medium",
                        "description": "File has very high entropy, possibly encrypted or compressed",
                    }
                )

            if null_bytes > len(data) * 0.3:
                security_indicators.append(
                    {
                        "type": "Many Null Bytes",
                        "severity": "low",
                        "description": "File contains many null bytes, typical of binary files",
                    }
                )

            # Check for suspicious patterns
            suspicious_strings = [b"eval(", b"exec(", b"system(", b"shell_exec"]
            for pattern in suspicious_strings:
                if pattern in data:
                    security_indicators.append(
                        {
                            "type": "Suspicious Code Pattern",
                            "severity": "high",
                            "description": f"Contains potentially dangerous pattern: {pattern.decode('utf-8', errors='ignore')}",
                        }
                    )

            return {
                "success": True,
                "file_info": file_info,
                "identification": {
                    "type": file_type,
                    "category": category,
                    "mime_type": mime_type,
                    "confidence": confidence,
                },
                "analysis": {
                    "entropy": entropy,
                    "size_analyzed": len(data),
                    "null_byte_ratio": null_bytes / len(data),
                    "printable_ratio": printable_bytes / len(data),
                    "unique_bytes": len(byte_counts),
                },
                "security": {
                    "indicators": security_indicators,
                    "hashes": hashes,
                },
                "analysis_time": analysis_time,
            }

        except PermissionError:
            return {
                "success": False,
                "error": "Permission denied",
                "file_info": {"path": str(file_path)},
                "analysis_time": time.time() - start_time,
            }
        except FileNotFoundError:
            return {
                "success": False,
                "error": "File not found",
                "file_info": {"path": str(file_path)},
                "analysis_time": time.time() - start_time,
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "file_info": {"path": str(file_path)},
                "analysis_time": time.time() - start_time,
            }


def format_output(result, format_type="text"):
    """Format analysis results for output."""
    if format_type == "json":
        return json.dumps(result, indent=2)

    elif format_type == "text":
        lines = []

        # Header
        lines.append("=" * 80)
        lines.append("FILE TYPE IDENTIFICATION ANALYSIS")
        lines.append("=" * 80)

        # File information
        if "file_info" in result:
            info = result["file_info"]
            lines.append(f"\n📁 FILE INFORMATION")
            lines.append("-" * 40)
            lines.append(f"Path: {info.get('path', 'Unknown')}")
            lines.append(f"Name: {info.get('name', 'Unknown')}")
            lines.append(f"Size: {info.get('size', 0):,} bytes")
            lines.append(f"Extension: {info.get('extension', 'None')}")

        if not result.get("success"):
            lines.append(f"\n❌ ERROR: {result.get('error', 'Unknown error')}")
            return "\n".join(lines)

        # Identification results
        if "identification" in result:
            ident = result["identification"]
            lines.append(f"\n🔍 IDENTIFICATION RESULTS")
            lines.append("-" * 40)
            lines.append(f"File Type: {ident.get('type', 'Unknown')}")
            lines.append(f"Category: {ident.get('category', 'Unknown')}")
            lines.append(f"MIME Type: {ident.get('mime_type', 'Unknown')}")
            lines.append(f"Confidence: {ident.get('confidence', 0):.1%}")

        # Analysis details
        if "analysis" in result:
            analysis = result["analysis"]
            lines.append(f"\n📊 ANALYSIS DETAILS")
            lines.append("-" * 40)
            lines.append(f"Entropy: {analysis.get('entropy', 0):.2f}")
            lines.append(f"Bytes Analyzed: {analysis.get('size_analyzed', 0):,}")
            lines.append(f"Null Byte Ratio: {analysis.get('null_byte_ratio', 0):.1%}")
            lines.append(f"Printable Ratio: {analysis.get('printable_ratio', 0):.1%}")
            lines.append(f"Unique Bytes: {analysis.get('unique_bytes', 0)}")

        # Security analysis
        if "security" in result:
            security = result["security"]

            if security.get("indicators"):
                lines.append(f"\n🔒 SECURITY INDICATORS")
                lines.append("-" * 40)
                for indicator in security["indicators"]:
                    severity = indicator.get("severity", "unknown").upper()
                    lines.append(f"[{severity}] {indicator.get('type', 'Unknown')}")
                    lines.append(f"  {indicator.get('description', 'No description')}")

            if security.get("hashes"):
                lines.append(f"\n🔐 FILE HASHES")
                lines.append("-" * 40)
                for alg, hash_value in security["hashes"].items():
                    lines.append(f"{alg.upper()}: {hash_value}")

        # Performance
        lines.append(f"\n⏱ PERFORMANCE")
        lines.append("-" * 40)
        lines.append(f"Analysis Time: {result.get('analysis_time', 0):.3f} seconds")

        lines.append("\n" + "=" * 80)
        return "\n".join(lines)

    else:
        return str(result)


def create_test_files():
    """Create test files for demonstration."""
    test_dir = Path("demo_samples")
    test_dir.mkdir(exist_ok=True)

    files_created = []

    # PDF file
    pdf_content = b"""%PDF-1.4
%\xe2\xe3\xcf\xd3
1 0 obj
<<
/Type /Catalog
/Pages 2 0 R
>>
endobj
2 0 obj
<<
/Type /Pages
/Kids [3 0 R]
/Count 1
>>
endobj
3 0 obj
<<
/Type /Page
/Parent 2 0 R
/MediaBox [0 0 612 792]
>>
endobj
xref
0 4
0000000000 65535 f
0000000010 00000 n
0000000053 00000 n
0000000100 00000 n
trailer
<<
/Size 4
/Root 1 0 R
>>
startxref
158
%%EOF"""

    pdf_path = test_dir / "sample.pdf"
    with open(pdf_path, "wb") as f:
        f.write(pdf_content)
    files_created.append(pdf_path)

    # PNG file
    png_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00IEND\xaeB`\x82"
    png_path = test_dir / "sample.png"
    with open(png_path, "wb") as f:
        f.write(png_content)
    files_created.append(png_path)

    # Text file
    text_content = b"""Hello, World!

This is a sample text file created for the File Type Identification Tool demonstration.

It contains multiple lines of text and should be correctly identified as a text file.

Features demonstrated:
- File type identification
- Entropy analysis
- Security scanning
- Hash calculation
- Metadata extraction

The tool analyzes files using various techniques including magic byte detection,
statistical analysis, and heuristic pattern matching.
"""
    text_path = test_dir / "sample.txt"
    with open(text_path, "wb") as f:
        f.write(text_content)
    files_created.append(text_path)

    # JSON file
    json_content = b"""{
    "name": "File Type Identification Tool",
    "version": "1.0.0",
    "description": "Advanced file analysis for cybersecurity and digital forensics",
    "features": [
        "Magic byte detection",
        "Entropy analysis",
        "Security scanning",
        "Multi-format output"
    ],
    "supported_formats": {
        "documents": ["PDF", "DOC", "RTF"],
        "images": ["PNG", "JPEG", "GIF"],
        "archives": ["ZIP", "RAR", "7Z"],
        "executables": ["EXE", "ELF", "Mach-O"]
    }
}"""
    json_path = test_dir / "sample.json"
    with open(json_path, "wb") as f:
        f.write(json_content)
    files_created.append(json_path)

    # High entropy file (simulated encrypted data)
    import random

    random.seed(42)  # For reproducible results
    entropy_content = bytes([random.randint(0, 255) for _ in range(2048)])
    entropy_path = test_dir / "encrypted.bin"
    with open(entropy_path, "wb") as f:
        f.write(entropy_content)
    files_created.append(entropy_path)

    # Suspicious script file
    script_content = b"""#!/bin/bash
# Suspicious script for demonstration
echo "This script contains suspicious patterns"
eval('malicious_code_here')
system('rm -rf /')
# This would trigger security warnings
"""
    script_path = test_dir / "suspicious.sh"
    with open(script_path, "wb") as f:
        f.write(script_content)
    files_created.append(script_path)

    return files_created


def main():
    """Main demonstration function."""
    import argparse

    parser = argparse.ArgumentParser(
        description="File Type Identification Tool - Demonstration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 demo.py sample.pdf
  python3 demo.py file1.exe file2.png --format json
  python3 demo.py --create-samples
        """,
    )

    parser.add_argument("files", nargs="*", help="Files to analyze")
    parser.add_argument(
        "--format",
        "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--create-samples", action="store_true", help="Create sample files for testing"
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true", help="Suppress headers and extra output"
    )

    args = parser.parse_args()

    if not args.quiet:
        print("File Type Identification Tool - Demonstration")
        print("=" * 50)

    # Create sample files if requested
    if args.create_samples:
        if not args.quiet:
            print("Creating sample files...")
        files_created = create_test_files()
        for file_path in files_created:
            if not args.quiet:
                print(f"  Created: {file_path}")
        if not args.quiet:
            print(f"\nCreated {len(files_created)} sample files in demo_samples/")
            print("Run: python3 demo.py demo_samples/*")
        return 0

    if not args.files:
        if not args.quiet:
            print("No files specified. Use --create-samples to create test files.")
            print("Usage: python3 demo.py <file1> [file2] ...")
        return 1

    # Initialize analyzer
    analyzer = SimpleFileAnalyzer()

    # Analyze each file
    results = []
    for file_path in args.files:
        if not args.quiet and len(args.files) > 1:
            print(f"\nAnalyzing: {file_path}")
            print("-" * 40)

        result = analyzer.analyze_file(file_path)
        results.append(result)

        if args.format == "text":
            if len(args.files) == 1 or not args.quiet:
                print(format_output(result, args.format))
        elif args.format == "json":
            if len(args.files) == 1:
                print(format_output(result, args.format))

    # For JSON format with multiple files, output as array
    if args.format == "json" and len(args.files) > 1:
        print(json.dumps(results, indent=2))

    # Summary for multiple files
    if not args.quiet and len(args.files) > 1:
        successful = sum(1 for r in results if r.get("success"))
        total_time = sum(r.get("analysis_time", 0) for r in results)

        print(f"\n📊 SUMMARY")
        print("=" * 30)
        print(f"Files analyzed: {len(args.files)}")
        print(f"Successful: {successful}")
        print(f"Failed: {len(args.files) - successful}")
        print(f"Total time: {total_time:.3f} seconds")
        print(f"Average time: {total_time / len(args.files):.3f} seconds")

    return 0


if __name__ == "__main__":
    sys.exit(main())
