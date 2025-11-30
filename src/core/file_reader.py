"""
File reader module for the file type identification tool.

This module handles file input validation, permission checking,
and data extraction for analysis.
"""

import hashlib
import logging
import mmap
import os
import stat
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

from .config import get_config


class FileReaderError(Exception):
    """Base exception for file reader errors."""

    pass


class FileNotFoundError(FileReaderError):
    """File not found error."""

    pass


class FilePermissionError(FileReaderError):
    """File permission error."""

    pass


class FileSizeError(FileReaderError):
    """File size error."""

    pass


class FileReader:
    """File reader with validation and security checks."""

    def __init__(self):
        """Initialize file reader."""
        self.config = get_config()
        self.logger = logging.getLogger(__name__)

    def validate_file(self, file_path: Union[str, Path]) -> Path:
        """
        Validate file exists and is readable.

        Args:
            file_path: Path to file

        Returns:
            Validated Path object

        Raises:
            FileNotFoundError: If file doesn't exist
            FilePermissionError: If file is not readable
            FileSizeError: If file is too large or empty
        """
        path = Path(file_path).resolve()

        # Check if file exists
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        # Check if it's a file (not a directory or special file)
        if not path.is_file():
            raise FileNotFoundError(f"Not a regular file: {path}")

        # Check read permissions
        if not os.access(path, os.R_OK):
            raise FilePermissionError(f"No read permission for file: {path}")

        # Check file size
        file_size = path.stat().st_size

        # Check if file is empty
        if file_size == 0:
            raise FileSizeError(f"File is empty: {path}")

        # Check maximum file size (convert MB to bytes)
        max_size = self.config.general.max_file_size * 1024 * 1024
        if max_size > 0 and file_size > max_size:
            raise FileSizeError(
                f"File too large: {file_size} bytes (max: {max_size} bytes)"
            )

        self.logger.debug(f"File validation passed: {path} ({file_size} bytes)")
        return path

    def get_file_info(self, file_path: Path) -> Dict[str, any]:
        """
        Get basic file information.

        Args:
            file_path: Path to file

        Returns:
            Dictionary containing file information
        """
        try:
            stat_info = file_path.stat()

            return {
                "path": str(file_path),
                "name": file_path.name,
                "size": stat_info.st_size,
                "modified": stat_info.st_mtime,
                "accessed": stat_info.st_atime,
                "created": stat_info.st_ctime,
                "mode": stat.filemode(stat_info.st_mode),
                "uid": stat_info.st_uid,
                "gid": stat_info.st_gid,
                "inode": stat_info.st_ino,
                "extension": file_path.suffix.lower(),
                "stem": file_path.stem,
            }
        except Exception as e:
            self.logger.error(f"Error getting file info for {file_path}: {e}")
            return {"path": str(file_path), "error": str(e)}

    def read_file_data(self, file_path: Path, max_bytes: Optional[int] = None) -> bytes:
        """
        Read file data with optional size limit.

        Args:
            file_path: Path to file
            max_bytes: Maximum bytes to read (None for entire file)

        Returns:
            File data as bytes

        Raises:
            FileReaderError: If reading fails
        """
        try:
            if max_bytes is None:
                # Read entire file
                with open(file_path, "rb") as f:
                    return f.read()
            else:
                # Read limited data
                with open(file_path, "rb") as f:
                    return f.read(max_bytes)

        except OSError as e:
            raise FileReaderError(f"Error reading file {file_path}: {e}")

    def read_signature_data(self, file_path: Path) -> bytes:
        """
        Read signature data from file beginning.

        Args:
            file_path: Path to file

        Returns:
            First N bytes for signature detection
        """
        signature_bytes = self.config.general.signature_bytes
        return self.read_file_data(file_path, signature_bytes)

    def read_with_mmap(self, file_path: Path) -> mmap.mmap:
        """
        Read file using memory mapping for large files.

        Args:
            file_path: Path to file

        Returns:
            Memory-mapped file object

        Raises:
            FileReaderError: If memory mapping fails
        """
        try:
            with open(file_path, "rb") as f:
                return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except Exception as e:
            raise FileReaderError(f"Error memory-mapping file {file_path}: {e}")

    def calculate_hashes(
        self, file_path: Path, algorithms: Optional[list] = None
    ) -> Dict[str, str]:
        """
        Calculate file hashes.

        Args:
            file_path: Path to file
            algorithms: List of hash algorithms to use

        Returns:
            Dictionary of hash algorithm -> hash value
        """
        if not algorithms:
            algorithms = self.config.analysis.hash_algorithms

        if not self.config.analysis.calculate_hashes:
            return {}

        hashes = {}

        try:
            # Initialize hash objects
            hash_objects = {}
            for algo in algorithms:
                try:
                    hash_objects[algo] = hashlib.new(algo)
                except ValueError:
                    self.logger.warning(f"Unsupported hash algorithm: {algo}")
                    continue

            # Read file and update hashes
            with open(file_path, "rb") as f:
                chunk_size = 8192
                while chunk := f.read(chunk_size):
                    for hash_obj in hash_objects.values():
                        hash_obj.update(chunk)

            # Get final hash values
            for algo, hash_obj in hash_objects.items():
                hashes[algo] = hash_obj.hexdigest()

        except Exception as e:
            self.logger.error(f"Error calculating hashes for {file_path}: {e}")

        return hashes

    def check_file_locks(self, file_path: Path) -> bool:
        """
        Check if file is locked or in use.

        Args:
            file_path: Path to file

        Returns:
            True if file appears to be locked
        """
        try:
            # Try to open file in write mode to check for locks
            with open(file_path, "r+b") as f:
                pass
            return False
        except (OSError, PermissionError):
            return True

    def is_text_file(self, data: bytes, sample_size: int = 1024) -> bool:
        """
        Determine if file appears to be text-based.

        Args:
            data: File data to check
            sample_size: Number of bytes to sample

        Returns:
            True if file appears to be text
        """
        if not data:
            return False

        # Sample data for analysis
        sample = data[:sample_size]

        # Check for null bytes (strong indicator of binary)
        if b"\x00" in sample:
            return False

        # Calculate ratio of printable characters
        printable_count = 0
        for byte in sample:
            if 32 <= byte <= 126 or byte in (9, 10, 13):  # Printable ASCII + whitespace
                printable_count += 1

        printable_ratio = printable_count / len(sample)

        # Consider text if > 95% printable characters
        return printable_ratio > 0.95

    def detect_encoding(self, data: bytes, sample_size: int = 1024) -> str:
        """
        Detect text encoding of file data.

        Args:
            data: File data to analyze
            sample_size: Number of bytes to sample

        Returns:
            Detected encoding name
        """
        if not data:
            return "unknown"

        sample = data[:sample_size]

        # Check for BOM (Byte Order Mark)
        if sample.startswith(b"\xff\xfe"):
            return "utf-16-le"
        elif sample.startswith(b"\xfe\xff"):
            return "utf-16-be"
        elif sample.startswith(b"\xef\xbb\xbf"):
            return "utf-8-sig"
        elif sample.startswith(b"\x00\x00\xfe\xff"):
            return "utf-32-be"
        elif sample.startswith(b"\xff\xfe\x00\x00"):
            return "utf-32-le"

        # Try common encodings
        encodings = ["utf-8", "ascii", "latin1", "cp1252", "iso-8859-1"]

        for encoding in encodings:
            try:
                sample.decode(encoding)
                return encoding
            except UnicodeDecodeError:
                continue

        return "binary"

    def safe_read_text(
        self, file_path: Path, encoding: str = None, max_chars: int = 10000
    ) -> str:
        """
        Safely read text content from file.

        Args:
            file_path: Path to file
            encoding: Text encoding to use
            max_chars: Maximum characters to read

        Returns:
            Text content (may be truncated)
        """
        try:
            if not encoding:
                # Detect encoding from sample
                sample = self.read_file_data(file_path, 1024)
                encoding = self.detect_encoding(sample)

            if encoding == "binary":
                return ""

            with open(file_path, "r", encoding=encoding, errors="ignore") as f:
                return f.read(max_chars)

        except Exception as e:
            self.logger.debug(f"Error reading text from {file_path}: {e}")
            return ""

    def read_file_complete(self, file_path: Union[str, Path]) -> Dict[str, any]:
        """
        Complete file reading with all metadata and validation.

        Args:
            file_path: Path to file

        Returns:
            Dictionary containing all file data and metadata
        """
        # Validate file
        validated_path = self.validate_file(file_path)

        # Get basic file info
        file_info = self.get_file_info(validated_path)

        # Read signature data
        signature_data = self.read_signature_data(validated_path)

        # Calculate hashes if enabled
        hashes = self.calculate_hashes(validated_path)

        # Detect if text file
        is_text = self.is_text_file(signature_data)

        # Get encoding if text file
        encoding = self.detect_encoding(signature_data) if is_text else "binary"

        # Read text content if it's a text file and small enough
        text_content = ""
        if is_text and file_info["size"] < 100000:  # 100KB limit for text preview
            text_content = self.safe_read_text(validated_path, encoding, 5000)

        return {
            "file_info": file_info,
            "signature_data": signature_data,
            "hashes": hashes,
            "is_text": is_text,
            "encoding": encoding,
            "text_preview": text_content[:500]
            if text_content
            else "",  # First 500 chars
            "full_text": text_content if len(text_content) <= 5000 else "",
            "is_locked": self.check_file_locks(validated_path),
        }

    def read_bytes_at_offset(self, file_path: Path, offset: int, length: int) -> bytes:
        """
        Read specific bytes from file at given offset.

        Args:
            file_path: Path to file
            offset: Byte offset to start reading
            length: Number of bytes to read

        Returns:
            Bytes read from file

        Raises:
            FileReaderError: If reading fails
        """
        try:
            with open(file_path, "rb") as f:
                f.seek(offset)
                return f.read(length)
        except Exception as e:
            raise FileReaderError(f"Error reading bytes at offset {offset}: {e}")

    def get_file_entropy_sample(
        self, file_path: Path, sample_size: int = 8192
    ) -> bytes:
        """
        Get sample data for entropy calculation.

        Args:
            file_path: Path to file
            sample_size: Size of sample to read

        Returns:
            Sample data for entropy analysis
        """
        file_size = file_path.stat().st_size

        if file_size <= sample_size:
            return self.read_file_data(file_path)

        # Read from multiple points in the file
        samples = []
        chunk_size = sample_size // 3

        # Beginning
        samples.append(self.read_file_data(file_path, chunk_size))

        # Middle
        middle_offset = file_size // 2
        samples.append(self.read_bytes_at_offset(file_path, middle_offset, chunk_size))

        # End
        end_offset = max(0, file_size - chunk_size)
        samples.append(self.read_bytes_at_offset(file_path, end_offset, chunk_size))

        return b"".join(samples)
