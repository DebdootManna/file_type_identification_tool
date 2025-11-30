"""
Main CLI entry point for the File Type Identification Tool.

This module provides the command-line interface for the file type identification
tool with support for various analysis levels, output formats, and options.
"""

import argparse
import logging
import sys
import time
from pathlib import Path
from typing import List, Union

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from analyzers.base import AnalysisLevel
from core.analyzer import AnalysisEngine
from core.config import get_config, reload_config
from output.formatter import OutputFormatter


def setup_logging(debug: bool = False, verbose: bool = False) -> None:
    """
    Setup logging configuration.

    Args:
        debug: Enable debug logging
        verbose: Enable verbose logging
    """
    if debug:
        level = logging.DEBUG
        format_str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    elif verbose:
        level = logging.INFO
        format_str = "%(levelname)s: %(message)s"
    else:
        level = logging.WARNING
        format_str = "%(message)s"

    logging.basicConfig(
        level=level,
        format=format_str,
        handlers=[logging.StreamHandler(sys.stderr)],
    )


def create_parser() -> argparse.ArgumentParser:
    """
    Create and configure argument parser.

    Returns:
        Configured ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        prog="file-analyzer",
        description="Advanced file type identification tool for cybersecurity and digital forensics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s document.pdf
  %(prog)s suspicious_file.bin --deep-analysis --security-analysis
  %(prog)s *.exe --output-format json --save-output results.json
  %(prog)s folder/ --recursive --analysis-level forensic
  %(prog)s malware.exe --yara-scan --ml-analysis --verbose

Analysis Levels:
  basic     - Quick signature and magic byte detection only
  standard  - Include entropy, strings, and heuristic analysis (default)
  deep      - Full structural parsing and metadata extraction
  forensic  - Security analysis and anomaly detection

Output Formats:
  text      - Human-readable text output (default)
  json      - Machine-readable JSON format
  xml       - XML format for integration
  yaml      - YAML format
  csv       - Comma-separated values (for multiple files)
        """,
    )

    # Positional arguments
    parser.add_argument(
        "files",
        nargs="+",
        help="File(s) or directory to analyze",
    )

    # Analysis options
    analysis_group = parser.add_argument_group("Analysis Options")
    analysis_group.add_argument(
        "--analysis-level",
        choices=["basic", "standard", "deep", "forensic"],
        default="standard",
        help="Depth of analysis to perform (default: standard)",
    )
    analysis_group.add_argument(
        "--deep-analysis",
        action="store_true",
        help="Enable deep structural parsing (equivalent to --analysis-level deep)",
    )
    analysis_group.add_argument(
        "--security-analysis",
        action="store_true",
        help="Enable security and obfuscation analysis",
    )
    analysis_group.add_argument(
        "--ml-analysis",
        action="store_true",
        help="Enable machine learning classification",
    )
    analysis_group.add_argument(
        "--yara-scan",
        action="store_true",
        help="Enable YARA rule scanning",
    )

    # File handling options
    file_group = parser.add_argument_group("File Handling")
    file_group.add_argument(
        "--recursive",
        "-r",
        action="store_true",
        help="Recursively analyze directories",
    )
    file_group.add_argument(
        "--max-file-size",
        type=int,
        metavar="MB",
        help="Maximum file size to analyze in MB",
    )
    file_group.add_argument(
        "--signature-bytes",
        type=int,
        metavar="N",
        help="Number of bytes to read for signature detection",
    )
    file_group.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links when analyzing directories",
    )

    # Output options
    output_group = parser.add_argument_group("Output Options")
    output_group.add_argument(
        "--output-format",
        "-f",
        choices=["text", "json", "xml", "yaml", "csv"],
        default="text",
        help="Output format (default: text)",
    )
    output_group.add_argument(
        "--save-output",
        "-o",
        metavar="FILE",
        help="Save output to file",
    )
    output_group.add_argument(
        "--no-colors",
        action="store_true",
        help="Disable colored output",
    )
    output_group.add_argument(
        "--include-raw-data",
        action="store_true",
        help="Include raw analysis data in output",
    )
    output_group.add_argument(
        "--summary-only",
        action="store_true",
        help="Show only summary information",
    )
    output_group.add_argument(
        "--table-format",
        action="store_true",
        help="Format multiple results as a table",
    )

    # Configuration options
    config_group = parser.add_argument_group("Configuration")
    config_group.add_argument(
        "--config",
        "-c",
        metavar="FILE",
        help="Configuration file path",
    )
    config_group.add_argument(
        "--list-types",
        action="store_true",
        help="List all supported file types and exit",
    )
    config_group.add_argument(
        "--list-analyzers",
        action="store_true",
        help="List all available analyzers and exit",
    )

    # Logging and debugging
    debug_group = parser.add_argument_group("Logging and Debugging")
    debug_group.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose output",
    )
    debug_group.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug output",
    )
    debug_group.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress all output except results",
    )
    debug_group.add_argument(
        "--stats",
        action="store_true",
        help="Show analysis statistics",
    )

    # Version
    parser.add_argument(
        "--version",
        action="version",
        version="File Type Identification Tool v1.0.0",
    )

    return parser


def collect_files(
    paths: List[Union[str, Path]],
    recursive: bool = False,
    follow_symlinks: bool = False,
) -> List[Path]:
    """
    Collect files from given paths.

    Args:
        paths: List of file/directory paths
        recursive: Recursively scan directories
        follow_symlinks: Follow symbolic links

    Returns:
        List of file paths to analyze
    """
    files = []

    for path_str in paths:
        path = Path(path_str).expanduser().resolve()

        if path.is_file():
            files.append(path)
        elif path.is_dir():
            if recursive:
                # Recursively find all files
                pattern = "**/*" if recursive else "*"
                for file_path in path.glob(pattern):
                    if file_path.is_file():
                        # Check symlinks
                        if file_path.is_symlink() and not follow_symlinks:
                            continue
                        files.append(file_path)
            else:
                # Only direct children
                for file_path in path.iterdir():
                    if file_path.is_file():
                        if file_path.is_symlink() and not follow_symlinks:
                            continue
                        files.append(file_path)
        else:
            print(f"Warning: Path not found or not accessible: {path}", file=sys.stderr)

    return sorted(list(set(files)))  # Remove duplicates and sort


def validate_args(args: argparse.Namespace) -> bool:
    """
    Validate command line arguments.

    Args:
        args: Parsed arguments

    Returns:
        True if arguments are valid
    """
    # Check for conflicting options
    if args.quiet and (args.verbose or args.debug):
        print(
            "Error: --quiet cannot be used with --verbose or --debug", file=sys.stderr
        )
        return False

    # Validate output file extension matches format
    if args.save_output and args.output_format != "text":
        output_path = Path(args.save_output)
        expected_ext = f".{args.output_format}"
        if not output_path.suffix.lower() == expected_ext:
            print(
                f"Warning: Output file extension should be {expected_ext} for {args.output_format} format",
                file=sys.stderr,
            )

    # Validate file size limit
    if args.max_file_size is not None and args.max_file_size <= 0:
        print("Error: --max-file-size must be positive", file=sys.stderr)
        return False

    # Validate signature bytes
    if args.signature_bytes is not None and args.signature_bytes < 4:
        print("Error: --signature-bytes must be at least 4", file=sys.stderr)
        return False

    return True


def list_supported_types(engine: AnalysisEngine) -> None:
    """
    List all supported file types.

    Args:
        engine: Analysis engine instance
    """
    print("Supported File Types:")
    print("=" * 50)

    supported_types = engine.get_supported_types()

    for analyzer_name, types in supported_types.items():
        if not types:
            continue

        print(f"\n{analyzer_name.replace('_', ' ').title()}:")
        print("-" * 30)

        for file_type in sorted(types):
            print(f"  • {file_type}")


def list_analyzers(engine: AnalysisEngine) -> None:
    """
    List all available analyzers.

    Args:
        engine: Analysis engine instance
    """
    print("Available Analyzers:")
    print("=" * 50)

    analyzer_info = engine.get_analyzer_info()

    for info in analyzer_info:
        status = "✓" if info["enabled"] else "✗"
        print(f"\n{status} {info['name']} (Priority: {info['priority']})")
        print(f"    {info['description']}")

        if info["required_data_size"] > 0:
            print(f"    Required data: {info['required_data_size']} bytes minimum")

        supported_count = len(info["supported_types"])
        if supported_count > 0:
            print(f"    Supports: {supported_count} file types")


def main() -> int:
    """
    Main entry point.

    Returns:
        Exit code (0 for success, non-zero for error)
    """
    parser = create_parser()
    args = parser.parse_args()

    # Validate arguments
    if not validate_args(args):
        return 1

    # Setup logging (do this early, before config loading)
    if not args.quiet:
        setup_logging(args.debug, args.verbose)

    try:
        # Load configuration
        config = get_config(args.config) if args.config else get_config()

        # Override config with command line arguments
        config.update_from_args(args)

        # Validate configuration
        config_errors = config.validate()
        if config_errors:
            print("Configuration errors:", file=sys.stderr)
            for error in config_errors:
                print(f"  • {error}", file=sys.stderr)
            return 1

        # Initialize analysis engine
        engine = AnalysisEngine(args.config)

        # Handle list operations
        if args.list_types:
            list_supported_types(engine)
            return 0

        if args.list_analyzers:
            list_analyzers(engine)
            return 0

        # Collect files to analyze
        files_to_analyze = collect_files(
            args.files, args.recursive, args.follow_symlinks
        )

        if not files_to_analyze:
            print("No files found to analyze", file=sys.stderr)
            return 1

        if not args.quiet:
            print(f"Found {len(files_to_analyze)} file(s) to analyze", file=sys.stderr)

        # Determine analysis level
        analysis_level = AnalysisLevel(args.analysis_level)
        if args.deep_analysis:
            analysis_level = AnalysisLevel.DEEP

        # Setup output formatter
        formatter = OutputFormatter(
            use_colors=not args.no_colors, include_raw_data=args.include_raw_data
        )

        # Analyze files
        results = []
        start_time = time.time()

        try:
            if len(files_to_analyze) == 1:
                # Single file analysis
                result = engine.analyze_file(
                    files_to_analyze[0], analysis_level=analysis_level
                )
                results.append(result)
            else:
                # Multiple file analysis
                results = engine.analyze_multiple_files(
                    files_to_analyze, analysis_level=analysis_level
                )

        except KeyboardInterrupt:
            print("\nAnalysis interrupted by user", file=sys.stderr)
            return 130  # Standard exit code for SIGINT

        total_time = time.time() - start_time

        # Format and output results
        try:
            if len(results) == 1 and not args.table_format:
                # Single result output
                output = formatter.format_result(results[0], args.output_format)
            elif args.output_format == "csv" or args.table_format:
                # Table/CSV format for multiple results
                if args.table_format and args.output_format == "text":
                    output = formatter.format_summary_table(results)
                else:
                    output = formatter.format_result(results, args.output_format)
            else:
                # Multiple results in specified format
                if args.output_format == "text":
                    # Create a comprehensive report
                    output = formatter.create_report(results)
                else:
                    # JSON/XML/YAML array
                    if args.output_format == "json":
                        import json

                        output = json.dumps(results, indent=2)
                    elif args.output_format == "xml":
                        output = formatter.format_xml({"results": results})
                    elif args.output_format == "yaml":
                        output = formatter.format_yaml({"results": results})

            # Output results
            if args.save_output:
                # Save to file
                with open(args.save_output, "w", encoding="utf-8") as f:
                    f.write(output)

                if not args.quiet:
                    print(f"Results saved to {args.save_output}", file=sys.stderr)
            else:
                # Print to stdout
                print(output)

        except Exception as e:
            print(f"Error formatting output: {e}", file=sys.stderr)
            return 1

        # Show statistics if requested
        if args.stats and not args.quiet:
            stats = engine.get_statistics()

            print("\nAnalysis Statistics:", file=sys.stderr)
            print(f"  Files processed: {stats['files_analyzed']}", file=sys.stderr)
            print(
                f"  Successful identifications: {stats['successful_identifications']}",
                file=sys.stderr,
            )
            print(f"  Success rate: {stats['success_rate']:.1%}", file=sys.stderr)
            print(f"  Total time: {total_time:.3f} seconds", file=sys.stderr)
            print(
                f"  Average time per file: {stats['average_analysis_time']:.3f} seconds",
                file=sys.stderr,
            )

        # Return appropriate exit code
        failed_analyses = sum(1 for r in results if not r.get("success", False))
        if failed_analyses > 0:
            if not args.quiet:
                print(
                    f"Warning: {failed_analyses} file(s) failed analysis",
                    file=sys.stderr,
                )
            return 2 if failed_analyses == len(results) else 0

        return 0

    except KeyboardInterrupt:
        print("\nInterrupted by user", file=sys.stderr)
        return 130
    except Exception as e:
        if args.debug:
            import traceback

            traceback.print_exc()
        else:
            print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
