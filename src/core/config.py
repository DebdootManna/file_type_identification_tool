"""
Configuration management for the file type identification tool.

This module handles loading, validating, and managing configuration settings
from YAML files, environment variables, and command line arguments.
"""

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import yaml
except ImportError:
    yaml = None


@dataclass
class GeneralConfig:
    """General configuration settings."""

    signature_bytes: int = 32
    max_file_size: int = 1024  # MB
    verbose: bool = False
    debug: bool = False


@dataclass
class AnalysisConfig:
    """Analysis configuration settings."""

    calculate_entropy: bool = True
    extract_strings: bool = True
    min_string_length: int = 4
    max_strings: int = 100
    calculate_hashes: bool = True
    hash_algorithms: List[str] = field(
        default_factory=lambda: ["md5", "sha1", "sha256"]
    )


@dataclass
class SignatureConfig:
    """Signature database configuration."""

    database_path: str = "data/signatures.json"
    enable_custom: bool = True
    custom_path: str = "data/custom_signatures.json"


@dataclass
class DeepAnalysisConfig:
    """Deep analysis configuration."""

    enabled: bool = False
    max_recursion: int = 5
    extract_embedded: bool = False


@dataclass
class SecurityConfig:
    """Security analysis configuration."""

    detect_obfuscation: bool = False
    detect_packers: bool = False
    entropy_threshold: float = 7.5
    suspicious_patterns: List[str] = field(
        default_factory=lambda: [
            "eval(",
            "exec(",
            "system(",
            "shell_exec",
            "base64_decode",
        ]
    )


@dataclass
class MLConfig:
    """Machine learning configuration."""

    enabled: bool = False
    model_path: str = "data/ml_models/classifier.pkl"
    confidence_threshold: float = 0.7


@dataclass
class YaraConfig:
    """YARA integration configuration."""

    enabled: bool = False
    rules_path: str = "data/yara_rules/"
    timeout: int = 30


@dataclass
class OutputConfig:
    """Output configuration."""

    format: str = "text"
    use_colors: bool = True
    show_confidence: bool = True
    include_raw_data: bool = False
    save_to_file: bool = False
    output_file: str = "results.json"


@dataclass
class PerformanceConfig:
    """Performance configuration."""

    multiprocessing: bool = False
    workers: int = 0  # 0 = auto
    chunk_size: int = 1024


@dataclass
class LoggingConfig:
    """Logging configuration."""

    level: str = "INFO"
    file: str = "logs/file_analyzer.log"
    to_file: bool = False
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"


@dataclass
class PluginConfig:
    """Plugin configuration."""

    directory: str = "plugins/"
    enabled: bool = False
    auto_load: bool = True


@dataclass
class APIConfig:
    """API configuration."""

    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 5000
    cors: bool = False


class Config:
    """Main configuration class."""

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_path: Path to configuration file
        """
        self.config_path = config_path
        self.logger = logging.getLogger(__name__)

        # Initialize configuration sections
        self.general = GeneralConfig()
        self.analysis = AnalysisConfig()
        self.signatures = SignatureConfig()
        self.deep_analysis = DeepAnalysisConfig()
        self.security = SecurityConfig()
        self.ml = MLConfig()
        self.yara = YaraConfig()
        self.output = OutputConfig()
        self.performance = PerformanceConfig()
        self.logging_config = LoggingConfig()
        self.plugins = PluginConfig()
        self.api = APIConfig()

        # Load configuration
        self.load_config()

        # Setup logging
        self.setup_logging()

    def load_config(self):
        """Load configuration from file and environment variables."""
        # Find configuration file
        config_file = self._find_config_file()

        if config_file and config_file.exists():
            self.logger.info(f"Loading configuration from {config_file}")
            self._load_from_file(config_file)
        else:
            self.logger.info("Using default configuration")

        # Override with environment variables
        self._load_from_env()

    def _find_config_file(self) -> Optional[Path]:
        """Find configuration file."""
        if self.config_path:
            return Path(self.config_path)

        # Search in common locations
        search_paths = [
            Path("config.yaml"),
            Path("config.yml"),
            Path("~/.config/file_analyzer/config.yaml").expanduser(),
            Path("/etc/file_analyzer/config.yaml"),
        ]

        for path in search_paths:
            if path.exists():
                return path

        return None

    def _load_from_file(self, config_file: Path):
        """Load configuration from YAML file."""
        if yaml is None:
            self.logger.warning(
                "YAML library not available - skipping config file loading"
            )
            return

        try:
            with open(config_file, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            if not data:
                return

            # Update configuration sections
            self._update_section(self.general, data.get("general", {}))
            self._update_section(self.analysis, data.get("analysis", {}))
            self._update_section(self.signatures, data.get("signatures", {}))
            self._update_section(self.deep_analysis, data.get("deep_analysis", {}))
            self._update_section(self.security, data.get("security", {}))
            self._update_section(self.ml, data.get("ml", {}))
            self._update_section(self.yara, data.get("yara", {}))
            self._update_section(self.output, data.get("output", {}))
            self._update_section(self.performance, data.get("performance", {}))
            self._update_section(self.logging_config, data.get("logging", {}))
            self._update_section(self.plugins, data.get("plugins", {}))
            self._update_section(self.api, data.get("api", {}))

        except Exception as e:
            self.logger.error(f"Error loading config file {config_file}: {e}")

    def _update_section(self, section, data: Dict[str, Any]):
        """Update configuration section with data."""
        for key, value in data.items():
            if hasattr(section, key):
                setattr(section, key, value)
            else:
                self.logger.warning(f"Unknown configuration key: {key}")

    def _load_from_env(self):
        """Load configuration from environment variables."""
        env_mappings = {
            "FILE_ANALYZER_DEBUG": ("general", "debug", bool),
            "FILE_ANALYZER_VERBOSE": ("general", "verbose", bool),
            "FILE_ANALYZER_MAX_FILE_SIZE": ("general", "max_file_size", int),
            "FILE_ANALYZER_SIGNATURE_BYTES": ("general", "signature_bytes", int),
            "FILE_ANALYZER_LOG_LEVEL": ("logging_config", "level", str),
            "FILE_ANALYZER_OUTPUT_FORMAT": ("output", "format", str),
            "FILE_ANALYZER_ML_ENABLED": ("ml", "enabled", bool),
            "FILE_ANALYZER_YARA_ENABLED": ("yara", "enabled", bool),
            "FILE_ANALYZER_SECURITY_ENABLED": ("security", "detect_obfuscation", bool),
        }

        for env_var, (section_name, key, type_func) in env_mappings.items():
            value = os.getenv(env_var)
            if value is not None:
                try:
                    section = getattr(self, section_name)
                    if type_func == bool:
                        # Handle boolean conversion
                        converted_value = value.lower() in ("true", "1", "yes", "on")
                    else:
                        converted_value = type_func(value)
                    setattr(section, key, converted_value)
                except (ValueError, AttributeError) as e:
                    self.logger.error(f"Error setting {env_var}: {e}")

    def setup_logging(self):
        """Setup logging configuration."""
        # Get numeric log level
        numeric_level = getattr(
            logging, self.logging_config.level.upper(), logging.INFO
        )

        # Configure root logger
        logging.basicConfig(
            level=numeric_level, format=self.logging_config.format, handlers=[]
        )

        # Add console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(numeric_level)
        formatter = logging.Formatter(self.logging_config.format)
        console_handler.setFormatter(formatter)
        logging.getLogger().addHandler(console_handler)

        # Add file handler if enabled
        if self.logging_config.to_file:
            try:
                # Create log directory if it doesn't exist
                log_file = Path(self.logging_config.file)
                log_file.parent.mkdir(parents=True, exist_ok=True)

                file_handler = logging.FileHandler(log_file)
                file_handler.setLevel(numeric_level)
                file_handler.setFormatter(formatter)
                logging.getLogger().addHandler(file_handler)
            except Exception as e:
                self.logger.error(f"Failed to setup file logging: {e}")

    def get_data_path(self, relative_path: str) -> Path:
        """
        Get absolute path for data files.

        Args:
            relative_path: Relative path from project root

        Returns:
            Absolute path to data file
        """
        # Try to find project root
        current_dir = Path(__file__).parent
        while current_dir.parent != current_dir:
            if (current_dir / "data").exists():
                return current_dir / relative_path
            current_dir = current_dir.parent

        # Fallback to relative path
        return Path(relative_path)

    def validate(self) -> List[str]:
        """
        Validate configuration settings.

        Returns:
            List of validation errors
        """
        errors = []

        # Validate general settings
        if self.general.signature_bytes < 4:
            errors.append("signature_bytes must be at least 4")

        if self.general.max_file_size < 0:
            errors.append("max_file_size cannot be negative")

        # Validate analysis settings
        if self.analysis.min_string_length < 1:
            errors.append("min_string_length must be at least 1")

        if self.analysis.max_strings < 1:
            errors.append("max_strings must be at least 1")

        # Validate file paths
        signature_path = self.get_data_path(self.signatures.database_path)
        if not signature_path.exists():
            errors.append(f"Signature database not found: {signature_path}")

        # Validate output format
        valid_formats = ["text", "json", "xml", "yaml"]
        if self.output.format not in valid_formats:
            errors.append(f"Invalid output format: {self.output.format}")

        # Validate log level
        valid_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if self.logging_config.level.upper() not in valid_levels:
            errors.append(f"Invalid log level: {self.logging_config.level}")

        # Validate security settings
        if self.security.entropy_threshold < 0 or self.security.entropy_threshold > 8:
            errors.append("entropy_threshold must be between 0 and 8")

        return errors

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "general": self.general.__dict__,
            "analysis": self.analysis.__dict__,
            "signatures": self.signatures.__dict__,
            "deep_analysis": self.deep_analysis.__dict__,
            "security": self.security.__dict__,
            "ml": self.ml.__dict__,
            "yara": self.yara.__dict__,
            "output": self.output.__dict__,
            "performance": self.performance.__dict__,
            "logging": self.logging_config.__dict__,
            "plugins": self.plugins.__dict__,
            "api": self.api.__dict__,
        }

    def save(self, path: Optional[str] = None):
        """
        Save configuration to file.

        Args:
            path: Path to save configuration file
        """
        if yaml is None:
            self.logger.error("Cannot save configuration - YAML library not available")
            return

        if not path:
            path = self.config_path or "config.yaml"

        try:
            with open(path, "w", encoding="utf-8") as f:
                yaml.dump(self.to_dict(), f, default_flow_style=False, indent=2)
            self.logger.info(f"Configuration saved to {path}")
        except Exception as e:
            self.logger.error(f"Error saving configuration: {e}")

    def update_from_args(self, args):
        """
        Update configuration from command line arguments.

        Args:
            args: Parsed command line arguments
        """
        # Map command line arguments to configuration
        arg_mappings = {
            "verbose": ("general", "verbose"),
            "debug": ("general", "debug"),
            "output_format": ("output", "format"),
            "no_colors": ("output", "use_colors", lambda x: not x),
            "save_output": ("output", "save_to_file"),
            "output_file": ("output", "output_file"),
            "max_file_size": ("general", "max_file_size"),
            "signature_bytes": ("general", "signature_bytes"),
            "deep_analysis": ("deep_analysis", "enabled"),
            "security_analysis": ("security", "detect_obfuscation"),
            "ml_analysis": ("ml", "enabled"),
            "yara_scan": ("yara", "enabled"),
        }

        for arg_name, mapping in arg_mappings.items():
            value = getattr(args, arg_name, None)
            if value is not None:
                section_name, key = mapping[:2]
                transform = mapping[2] if len(mapping) > 2 else None

                section = getattr(self, section_name)
                final_value = transform(value) if transform else value
                setattr(section, key, final_value)

    def __str__(self) -> str:
        """String representation of configuration."""
        return f"Config(general={self.general}, analysis={self.analysis})"

    def __repr__(self) -> str:
        """Detailed string representation."""
        return f"<Config: {len(self.to_dict())} sections>"


# Global configuration instance
config = None


def get_config(config_path: Optional[str] = None) -> Config:
    """
    Get global configuration instance.

    Args:
        config_path: Path to configuration file

    Returns:
        Configuration instance
    """
    global config
    if config is None:
        config = Config(config_path)
    return config


def reload_config(config_path: Optional[str] = None):
    """
    Reload configuration.

    Args:
        config_path: Path to configuration file
    """
    global config
    config = Config(config_path)
    return config
