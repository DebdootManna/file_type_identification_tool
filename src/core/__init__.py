"""
Core module for the File Type Identification Tool.

This module contains the fundamental components for file analysis including
the main analysis engine, configuration management, file reading utilities,
and signature database functionality.
"""

from .analyzer import AnalysisEngine
from .config import Config, get_config, reload_config
from .file_reader import FileReader, FileReaderError
from .signature_db import SignatureDatabase, SignatureMatch

__all__ = [
    "AnalysisEngine",
    "Config",
    "get_config",
    "reload_config",
    "FileReader",
    "FileReaderError",
    "SignatureDatabase",
    "SignatureMatch",
]
