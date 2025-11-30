"""
Base parser classes for format-specific file analysis.

This module provides the abstract base classes and common interfaces for
implementing specialized file format parsers that extract detailed structural
information and metadata.
"""

import logging
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional, Union


class ParsingLevel(Enum):
    """Parsing depth levels."""

    BASIC = "basic"  # Basic structure and headers only
    STANDARD = "standard"  # Include metadata and main structures
    DEEP = "deep"  # Full parsing with all details
    FORENSIC = "forensic"  # Maximum detail for forensic analysis


class ParsingResult:
    """Container for parsing results."""

    def __init__(self, parser_name: str, file_format: str):
        """
        Initialize parsing result.

        Args:
            parser_name: Name of the parser
            file_format: Detected file format
        """
        self.parser_name = parser_name
        self.file_format = file_format
        self.success = False
        self.metadata = {}
        self.structure = {}
        self.embedded_files = []
        self.warnings = []
        self.errors = []
        self.raw_data = {}

    def add_metadata(self, key: str, value: Any):
        """Add metadata entry."""
        self.metadata[key] = value

    def add_structure_info(self, component: str, info: Dict[str, Any]):
        """Add structural information."""
        self.structure[component] = info

    def add_embedded_file(
        self, name: str, file_type: str, data: bytes = None, metadata: Dict = None
    ):
        """Add information about embedded file."""
        embedded_info = {
            "name": name,
            "type": file_type,
            "size": len(data) if data else 0,
            "metadata": metadata or {},
        }

        if data:
            embedded_info["data"] = data

        self.embedded_files.append(embedded_info)

    def add_warning(self, warning: str):
        """Add a warning message."""
        self.warnings.append(warning)

    def add_error(self, error: str):
        """Add an error message."""
        self.errors.append(error)

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "parser": self.parser_name,
            "format": self.file_format,
            "success": self.success,
            "metadata": self.metadata,
            "structure": self.structure,
            "embedded_files": self.embedded_files,
            "warnings": self.warnings,
            "errors": self.errors,
            "raw_data": self.raw_data if self.raw_data else None,
        }


class BaseParser(ABC):
    """Abstract base class for file format parsers."""

    def __init__(self, name: str, supported_formats: List[str], description: str = ""):
        """
        Initialize parser.

        Args:
            name: Parser name
            supported_formats: List of supported file formats/types
            description: Description of parser functionality
        """
        self.name = name
        self.supported_formats = supported_formats
        self.description = description
        self.logger = logging.getLogger(f"parser.{name}")
        self.enabled = True

    def __str__(self):
        return f"{self.name} ({', '.join(self.supported_formats)})"

    def __repr__(self):
        return f"<{self.__class__.__name__}: {self.name}>"

    @abstractmethod
    def can_parse(self, file_data: bytes, file_type: str = None) -> bool:
        """
        Check if this parser can handle the given file.

        Args:
            file_data: Raw file data
            file_type: Optional detected file type

        Returns:
            True if parser can handle this file
        """
        pass

    @abstractmethod
    def parse(
        self,
        file_data: bytes,
        parsing_level: ParsingLevel = ParsingLevel.STANDARD,
        **kwargs,
    ) -> ParsingResult:
        """
        Parse file data and extract information.

        Args:
            file_data: Raw file data
            parsing_level: Depth of parsing to perform
            **kwargs: Additional parsing parameters

        Returns:
            ParsingResult containing extracted information
        """
        pass

    def validate_data(self, file_data: bytes) -> bool:
        """
        Validate file data before parsing.

        Args:
            file_data: File data to validate

        Returns:
            True if data is valid for parsing
        """
        return bool(file_data)

    def get_supported_formats(self) -> List[str]:
        """
        Get list of supported file formats.

        Returns:
            List of supported format identifiers
        """
        return self.supported_formats.copy()

    def get_required_data_size(self) -> int:
        """
        Get minimum number of bytes required for parsing.

        Returns:
            Minimum bytes needed (0 = any amount)
        """
        return 0

    def configure(self, config: Dict[str, Any]):
        """
        Configure parser with settings.

        Args:
            config: Configuration dictionary
        """
        self.enabled = config.get("enabled", True)


class StructuredParser(BaseParser):
    """Base class for parsers that handle structured file formats."""

    def __init__(self, name: str, supported_formats: List[str], **kwargs):
        """Initialize structured parser."""
        super().__init__(name, supported_formats, **kwargs)

    def parse_header(self, file_data: bytes) -> Dict[str, Any]:
        """
        Parse file header information.

        Args:
            file_data: Raw file data

        Returns:
            Header information dictionary
        """
        return {}

    def parse_metadata(self, file_data: bytes) -> Dict[str, Any]:
        """
        Parse metadata information.

        Args:
            file_data: Raw file data

        Returns:
            Metadata dictionary
        """
        return {}

    def extract_embedded_content(self, file_data: bytes) -> List[Dict[str, Any]]:
        """
        Extract embedded files or content.

        Args:
            file_data: Raw file data

        Returns:
            List of embedded content information
        """
        return []


class BinaryParser(BaseParser):
    """Base class for binary file format parsers."""

    def __init__(self, name: str, supported_formats: List[str], **kwargs):
        """Initialize binary parser."""
        super().__init__(name, supported_formats, **kwargs)

    def read_uint8(self, data: bytes, offset: int) -> int:
        """Read unsigned 8-bit integer from data."""
        if offset >= len(data):
            raise IndexError("Offset beyond data length")
        return data[offset]

    def read_uint16_le(self, data: bytes, offset: int) -> int:
        """Read unsigned 16-bit little-endian integer from data."""
        if offset + 1 >= len(data):
            raise IndexError("Offset beyond data length")
        return int.from_bytes(
            data[offset : offset + 2], byteorder="little", signed=False
        )

    def read_uint16_be(self, data: bytes, offset: int) -> int:
        """Read unsigned 16-bit big-endian integer from data."""
        if offset + 1 >= len(data):
            raise IndexError("Offset beyond data length")
        return int.from_bytes(data[offset : offset + 2], byteorder="big", signed=False)

    def read_uint32_le(self, data: bytes, offset: int) -> int:
        """Read unsigned 32-bit little-endian integer from data."""
        if offset + 3 >= len(data):
            raise IndexError("Offset beyond data length")
        return int.from_bytes(
            data[offset : offset + 4], byteorder="little", signed=False
        )

    def read_uint32_be(self, data: bytes, offset: int) -> int:
        """Read unsigned 32-bit big-endian integer from data."""
        if offset + 3 >= len(data):
            raise IndexError("Offset beyond data length")
        return int.from_bytes(data[offset : offset + 4], byteorder="big", signed=False)

    def read_string(
        self, data: bytes, offset: int, length: int, encoding: str = "ascii"
    ) -> str:
        """
        Read string from data.

        Args:
            data: Raw data
            offset: Starting offset
            length: String length
            encoding: Text encoding

        Returns:
            Decoded string
        """
        if offset + length > len(data):
            raise IndexError("String extends beyond data length")

        try:
            return data[offset : offset + length].decode(encoding, errors="ignore")
        except UnicodeDecodeError:
            return data[offset : offset + length].decode("latin1", errors="ignore")

    def read_null_terminated_string(
        self, data: bytes, offset: int, max_length: int = None, encoding: str = "ascii"
    ) -> str:
        """
        Read null-terminated string from data.

        Args:
            data: Raw data
            offset: Starting offset
            max_length: Maximum string length to read
            encoding: Text encoding

        Returns:
            Decoded string
        """
        end_offset = len(data)

        if max_length:
            end_offset = min(end_offset, offset + max_length)

        # Find null terminator
        for i in range(offset, end_offset):
            if data[i] == 0:
                end_offset = i
                break

        return self.read_string(data, offset, end_offset - offset, encoding)


class TextParser(BaseParser):
    """Base class for text-based file format parsers."""

    def __init__(self, name: str, supported_formats: List[str], **kwargs):
        """Initialize text parser."""
        super().__init__(name, supported_formats, **kwargs)

    def detect_encoding(self, data: bytes) -> str:
        """
        Detect text encoding of data.

        Args:
            data: Raw data to analyze

        Returns:
            Detected encoding name
        """
        # Check for BOM
        if data.startswith(b"\xff\xfe"):
            return "utf-16-le"
        elif data.startswith(b"\xfe\xff"):
            return "utf-16-be"
        elif data.startswith(b"\xef\xbb\xbf"):
            return "utf-8-sig"

        # Try common encodings
        encodings = ["utf-8", "ascii", "latin1", "cp1252"]

        for encoding in encodings:
            try:
                data[:1024].decode(encoding)
                return encoding
            except UnicodeDecodeError:
                continue

        return "latin1"  # Fallback

    def parse_lines(self, data: bytes, encoding: str = None) -> List[str]:
        """
        Parse text data into lines.

        Args:
            data: Raw text data
            encoding: Text encoding (auto-detect if None)

        Returns:
            List of text lines
        """
        if not encoding:
            encoding = self.detect_encoding(data)

        try:
            text = data.decode(encoding, errors="ignore")
            return text.splitlines()
        except Exception as e:
            self.logger.error(f"Error parsing lines: {e}")
            return []


class ParsingError(Exception):
    """Base exception for parsing errors."""

    pass


class InvalidFormatError(ParsingError):
    """Exception raised when file format is invalid or corrupted."""

    pass


class UnsupportedFeatureError(ParsingError):
    """Exception raised when encountering unsupported format features."""

    pass


class InsufficientDataError(ParsingError):
    """Exception raised when there's not enough data to parse."""

    pass
