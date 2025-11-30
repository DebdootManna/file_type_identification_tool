"""
Output formatter for the file type identification tool.

This module provides various output formats for analysis results including
human-readable text, JSON, XML, and YAML formats with color support.
"""

import json
import logging
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import yaml
except ImportError:
    yaml = None

try:
    from colorama import Back, Fore, Style, init

    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False

    # Fallback color constants
    class Fore:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = RESET = ""

    class Back:
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = RESET = ""

    class Style:
        DIM = NORMAL = BRIGHT = RESET_ALL = ""


try:
    from tabulate import tabulate

    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False


class OutputFormatter:
    """Formats analysis results for various output targets."""

    def __init__(self, use_colors: bool = True, include_raw_data: bool = False):
        """
        Initialize output formatter.

        Args:
            use_colors: Enable colored output
            include_raw_data: Include raw analysis data in output
        """
        self.use_colors = use_colors and COLORS_AVAILABLE
        self.include_raw_data = include_raw_data
        self.logger = logging.getLogger(__name__)

    def format_result(self, result: Dict[str, Any], output_format: str = "text") -> str:
        """
        Format analysis result according to specified format.

        Args:
            result: Analysis result dictionary
            output_format: Output format (text, json, xml, yaml)

        Returns:
            Formatted result string
        """
        try:
            if output_format.lower() == "json":
                return self.format_json(result)
            elif output_format.lower() == "xml":
                return self.format_xml(result)
            elif output_format.lower() == "yaml":
                return self.format_yaml(result)
            elif output_format.lower() == "csv":
                return self.format_csv([result])
            else:
                return self.format_text(result)
        except Exception as e:
            self.logger.error(f"Error formatting output: {e}")
            return f"Error formatting output: {str(e)}"

    def format_text(self, result: Dict[str, Any]) -> str:
        """
        Format result as human-readable text.

        Args:
            result: Analysis result dictionary

        Returns:
            Formatted text output
        """
        output = []

        # Header
        output.append(self._colored("=" * 80, Fore.CYAN))
        output.append(
            self._colored("FILE TYPE IDENTIFICATION REPORT", Fore.CYAN, Style.BRIGHT)
        )
        output.append(self._colored("=" * 80, Fore.CYAN))
        output.append("")

        # Basic file information
        file_info = result.get("file_info", {})
        output.append(self._colored("📁 FILE INFORMATION", Fore.YELLOW, Style.BRIGHT))
        output.append(self._colored("-" * 40, Fore.YELLOW))

        output.append(
            f"Path: {self._colored(result.get('file_path', 'Unknown'), Fore.WHITE, Style.BRIGHT)}"
        )

        if file_info:
            output.append(f"Size: {self._format_file_size(file_info.get('size', 0))}")
            output.append(
                f"Modified: {self._format_timestamp(file_info.get('modified'))}"
            )
            output.append(f"Extension: {file_info.get('extension', 'None')}")

        # Analysis summary
        summary = result.get("summary", {})
        if summary:
            output.append("")
            output.append(
                self._colored("🔍 ANALYSIS RESULTS", Fore.GREEN, Style.BRIGHT)
            )
            output.append(self._colored("-" * 40, Fore.GREEN))

            identified_type = summary.get("identified_type", "Unknown")
            confidence = summary.get("confidence", 0.0)

            # Color code based on confidence
            if confidence > 0.8:
                type_color = Fore.GREEN
            elif confidence > 0.5:
                type_color = Fore.YELLOW
            else:
                type_color = Fore.RED

            output.append(
                f"Identified Type: {self._colored(identified_type, type_color, Style.BRIGHT)}"
            )
            output.append(f"MIME Type: {summary.get('mime_type', 'Unknown')}")
            output.append(f"Confidence: {self._format_confidence(confidence)}")
            output.append(f"Category: {summary.get('category', 'Unknown').title()}")

            # Consensus information
            consensus = summary.get("consensus", {})
            if consensus:
                strength = consensus.get("strength", "unknown")
                agreeing = consensus.get("agreeing_analyzers", 0)
                total = consensus.get("total_analyzers", 0)

                strength_color = {
                    "strong": Fore.GREEN,
                    "moderate": Fore.YELLOW,
                    "weak": Fore.RED,
                    "none": Fore.RED,
                }.get(strength, Fore.WHITE)

                output.append(
                    f"Consensus: {self._colored(strength.title(), strength_color)} ({agreeing}/{total} analyzers)"
                )

        # Metadata
        metadata = result.get("metadata", {})
        if metadata and any(metadata.values()):
            output.append("")
            output.append(self._colored("📊 METADATA", Fore.BLUE, Style.BRIGHT))
            output.append(self._colored("-" * 40, Fore.BLUE))

            # Hashes
            hashes = metadata.get("hashes", {})
            if hashes:
                output.append("File Hashes:")
                for algo, hash_value in hashes.items():
                    output.append(f"  {algo.upper()}: {hash_value}")

            # Encoding and text info
            if metadata.get("is_text"):
                encoding = metadata.get("encoding", "unknown")
                output.append(f"Text Encoding: {encoding}")

        # Analyzer results
        analyzer_results = result.get("analyzer_results", {})
        if analyzer_results:
            output.append("")
            output.append(
                self._colored("🔬 ANALYZER DETAILS", Fore.MAGENTA, Style.BRIGHT)
            )
            output.append(self._colored("-" * 40, Fore.MAGENTA))

            for analyzer_name, analyzer_result in analyzer_results.items():
                if not analyzer_result:
                    continue

                output.append(
                    f"\n{self._colored(analyzer_name.replace('_', ' ').title(), Fore.CYAN, Style.BRIGHT)}:"
                )

                # File type detection
                if analyzer_result.get("file_type"):
                    output.append(f"  Type: {analyzer_result['file_type']}")
                    output.append(
                        f"  Confidence: {self._format_confidence(analyzer_result.get('confidence', 0.0))}"
                    )

                # Indicators
                indicators = analyzer_result.get("indicators", [])
                if indicators:
                    output.append("  Indicators:")
                    for indicator in indicators[:5]:  # Show top 5
                        name = indicator.get("indicator", "").replace("_", " ").title()
                        conf = indicator.get("confidence", 0.0)
                        output.append(f"    • {name} ({self._format_confidence(conf)})")

                # Warnings and errors
                warnings = analyzer_result.get("warnings", [])
                if warnings:
                    output.append(f"  {self._colored('Warnings:', Fore.YELLOW)}")
                    for warning in warnings:
                        output.append(f"    ⚠ {warning}")

                errors = analyzer_result.get("errors", [])
                if errors:
                    output.append(f"  {self._colored('Errors:', Fore.RED)}")
                    for error in errors:
                        output.append(f"    ❌ {error}")

        # Overall warnings and errors
        warnings = result.get("warnings", [])
        errors = result.get("errors", [])

        if warnings or errors:
            output.append("")
            output.append(self._colored("⚠ ISSUES", Fore.YELLOW, Style.BRIGHT))
            output.append(self._colored("-" * 40, Fore.YELLOW))

            for warning in warnings:
                output.append(
                    f"{self._colored('WARNING:', Fore.YELLOW, Style.BRIGHT)} {warning}"
                )

            for error in errors:
                output.append(
                    f"{self._colored('ERROR:', Fore.RED, Style.BRIGHT)} {error}"
                )

        # Analysis statistics
        analysis_time = result.get("analysis_time", 0)
        if analysis_time:
            output.append("")
            output.append(self._colored("⏱ PERFORMANCE", Fore.CYAN, Style.BRIGHT))
            output.append(self._colored("-" * 40, Fore.CYAN))
            output.append(f"Analysis Time: {analysis_time:.3f} seconds")

        output.append("")
        output.append(self._colored("=" * 80, Fore.CYAN))

        return "\n".join(output)

    def format_json(self, result: Dict[str, Any]) -> str:
        """
        Format result as JSON.

        Args:
            result: Analysis result dictionary

        Returns:
            JSON formatted string
        """
        # Clean up result for JSON serialization
        clean_result = self._clean_for_json(result)

        # Add formatting metadata
        clean_result["_metadata"] = {
            "format": "json",
            "generated_at": datetime.now().isoformat(),
            "tool": "File Type Identification Tool",
        }

        return json.dumps(clean_result, indent=2, ensure_ascii=False)

    def format_xml(self, result: Dict[str, Any]) -> str:
        """
        Format result as XML.

        Args:
            result: Analysis result dictionary

        Returns:
            XML formatted string
        """
        root = ET.Element("file_analysis")

        # Add metadata
        metadata = ET.SubElement(root, "metadata")
        ET.SubElement(metadata, "format").text = "xml"
        ET.SubElement(metadata, "generated_at").text = datetime.now().isoformat()
        ET.SubElement(metadata, "tool").text = "File Type Identification Tool"

        # Convert result to XML
        self._dict_to_xml(result, root)

        # Format and return
        return self._prettify_xml(root)

    def format_yaml(self, result: Dict[str, Any]) -> str:
        """
        Format result as YAML.

        Args:
            result: Analysis result dictionary

        Returns:
            YAML formatted string
        """
        if yaml is None:
            return "YAML formatting not available (PyYAML not installed)"

        # Clean up result for YAML serialization
        clean_result = self._clean_for_json(result)

        # Add formatting metadata
        clean_result["_metadata"] = {
            "format": "yaml",
            "generated_at": datetime.now().isoformat(),
            "tool": "File Type Identification Tool",
        }

        return yaml.dump(clean_result, default_flow_style=False, allow_unicode=True)

    def format_csv(self, results: List[Dict[str, Any]]) -> str:
        """
        Format multiple results as CSV.

        Args:
            results: List of analysis results

        Returns:
            CSV formatted string
        """
        if not results:
            return "file_path,identified_type,confidence,category,mime_type\n"

        csv_lines = []
        csv_lines.append(
            "file_path,identified_type,confidence,category,mime_type,analysis_time,success"
        )

        for result in results:
            summary = result.get("summary", {})
            file_path = result.get("file_path", "")
            identified_type = summary.get("identified_type", "Unknown")
            confidence = summary.get("confidence", 0.0)
            category = summary.get("category", "Unknown")
            mime_type = summary.get("mime_type", "")
            analysis_time = result.get("analysis_time", 0.0)
            success = result.get("success", False)

            csv_lines.append(
                f'"{file_path}","{identified_type}",{confidence:.3f},"{category}","{mime_type}",{analysis_time:.3f},{success}'
            )

        return "\n".join(csv_lines)

    def format_summary_table(self, results: List[Dict[str, Any]]) -> str:
        """
        Format multiple results as a summary table.

        Args:
            results: List of analysis results

        Returns:
            Formatted table string
        """
        if not TABULATE_AVAILABLE:
            return self.format_csv(results)

        headers = ["File", "Type", "Confidence", "Category", "Time (s)"]
        table_data = []

        for result in results:
            summary = result.get("summary", {})
            file_path = result.get("file_path", "")

            # Truncate long file paths
            if len(file_path) > 40:
                display_path = "..." + file_path[-37:]
            else:
                display_path = file_path

            identified_type = summary.get("identified_type", "Unknown")
            confidence = summary.get("confidence", 0.0)
            category = summary.get("category", "Unknown")
            analysis_time = result.get("analysis_time", 0.0)

            # Color code confidence if colors are enabled
            if self.use_colors:
                confidence_str = self._format_confidence(confidence)
            else:
                confidence_str = f"{confidence:.1%}"

            table_data.append(
                [
                    display_path,
                    identified_type,
                    confidence_str,
                    category.title(),
                    f"{analysis_time:.3f}",
                ]
            )

        return tabulate(table_data, headers=headers, tablefmt="grid")

    def _colored(self, text: str, *colors) -> str:
        """Apply colors to text if colors are enabled."""
        if not self.use_colors:
            return text
        return "".join(colors) + str(text) + Style.RESET_ALL

    def _format_confidence(self, confidence: float) -> str:
        """Format confidence score with color coding."""
        percentage = f"{confidence:.1%}"

        if not self.use_colors:
            return percentage

        if confidence > 0.8:
            return self._colored(percentage, Fore.GREEN, Style.BRIGHT)
        elif confidence > 0.5:
            return self._colored(percentage, Fore.YELLOW)
        else:
            return self._colored(percentage, Fore.RED)

    def _format_file_size(self, size_bytes: int) -> str:
        """Format file size in human-readable format."""
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} PB"

    def _format_timestamp(self, timestamp: Optional[float]) -> str:
        """Format timestamp as readable date."""
        if timestamp is None:
            return "Unknown"
        try:
            return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OSError):
            return "Invalid"

    def _clean_for_json(self, obj: Any) -> Any:
        """Clean object for JSON serialization."""
        if isinstance(obj, dict):
            return {k: self._clean_for_json(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._clean_for_json(item) for item in obj]
        elif isinstance(obj, bytes):
            return obj.hex()
        elif isinstance(obj, (int, float, str, bool, type(None))):
            return obj
        else:
            return str(obj)

    def _dict_to_xml(self, data: Dict[str, Any], parent: ET.Element):
        """Convert dictionary to XML elements."""
        for key, value in data.items():
            # Clean key for XML
            clean_key = str(key).replace(" ", "_").replace("-", "_")

            if isinstance(value, dict):
                child = ET.SubElement(parent, clean_key)
                self._dict_to_xml(value, child)
            elif isinstance(value, list):
                for item in value:
                    child = ET.SubElement(parent, clean_key)
                    if isinstance(item, dict):
                        self._dict_to_xml(item, child)
                    else:
                        child.text = str(item)
            else:
                child = ET.SubElement(parent, clean_key)
                child.text = str(value) if value is not None else ""

    def _prettify_xml(self, elem: ET.Element) -> str:
        """Format XML with proper indentation."""
        from xml.dom import minidom

        rough_string = ET.tostring(elem, encoding="unicode")
        reparsed = minidom.parseString(rough_string)
        return reparsed.toprettyxml(indent="  ")

    def save_result(
        self, result: Dict[str, Any], file_path: str, output_format: str = "json"
    ):
        """
        Save formatted result to file.

        Args:
            result: Analysis result dictionary
            file_path: Path to save file
            output_format: Output format
        """
        try:
            formatted_output = self.format_result(result, output_format)

            with open(file_path, "w", encoding="utf-8") as f:
                f.write(formatted_output)

            self.logger.info(f"Result saved to {file_path} in {output_format} format")
        except Exception as e:
            self.logger.error(f"Error saving result to {file_path}: {e}")
            raise

    def create_report(
        self, results: List[Dict[str, Any]], title: str = "File Analysis Report"
    ) -> str:
        """
        Create a comprehensive report from multiple results.

        Args:
            results: List of analysis results
            title: Report title

        Returns:
            Formatted report string
        """
        report = []

        # Header
        report.append(self._colored("=" * 100, Fore.CYAN))
        report.append(self._colored(title.center(100), Fore.CYAN, Style.BRIGHT))
        report.append(self._colored("=" * 100, Fore.CYAN))
        report.append("")

        # Summary statistics
        total_files = len(results)
        successful = sum(1 for r in results if r.get("success", False))

        report.append(self._colored("📊 SUMMARY STATISTICS", Fore.YELLOW, Style.BRIGHT))
        report.append(self._colored("-" * 50, Fore.YELLOW))
        report.append(f"Total Files Analyzed: {total_files}")
        report.append(f"Successfully Identified: {successful}")
        report.append(
            f"Success Rate: {successful / total_files:.1%}"
            if total_files > 0
            else "Success Rate: 0%"
        )

        if results:
            avg_time = sum(r.get("analysis_time", 0) for r in results) / len(results)
            report.append(f"Average Analysis Time: {avg_time:.3f} seconds")

        report.append("")

        # File type distribution
        type_counts = {}
        for result in results:
            if result.get("success"):
                file_type = result.get("summary", {}).get("identified_type", "Unknown")
                type_counts[file_type] = type_counts.get(file_type, 0) + 1

        if type_counts:
            report.append(
                self._colored("📁 FILE TYPE DISTRIBUTION", Fore.GREEN, Style.BRIGHT)
            )
            report.append(self._colored("-" * 50, Fore.GREEN))
            for file_type, count in sorted(
                type_counts.items(), key=lambda x: x[1], reverse=True
            ):
                percentage = count / total_files * 100
                report.append(f"{file_type}: {count} ({percentage:.1f}%)")
            report.append("")

        # Summary table
        if TABULATE_AVAILABLE:
            report.append(self._colored("📋 DETAILED RESULTS", Fore.BLUE, Style.BRIGHT))
            report.append(self._colored("-" * 50, Fore.BLUE))
            report.append(self.format_summary_table(results))

        report.append("")
        report.append(self._colored("=" * 100, Fore.CYAN))

        return "\n".join(report)
