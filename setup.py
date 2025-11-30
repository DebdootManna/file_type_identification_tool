#!/usr/bin/env python3
"""
Setup script for the File Type Identification Tool.

This script configures the package for installation via pip,
including dependencies, entry points, and metadata.
"""

import os
from pathlib import Path

from setuptools import find_packages, setup

# Read the README file
current_dir = Path(__file__).parent
long_description = (current_dir / "README.md").read_text(encoding="utf-8")

# Read the requirements file
requirements = []
requirements_file = current_dir / "requirements.txt"
if requirements_file.exists():
    with open(requirements_file, "r", encoding="utf-8") as f:
        requirements = [
            line.strip() for line in f if line.strip() and not line.startswith("#")
        ]

# Optional dependencies for enhanced features
extras_require = {
    "full": [
        "yara-python>=4.2.0",
        "scikit-learn>=1.0.0",
        "joblib>=1.1.0",
        "pefile>=2022.5.30",
        "pyelftools>=0.29",
        "Pillow>=9.0.0",
        "tabulate>=0.9.0",
        "colorama>=0.4.4",
    ],
    "security": [
        "yara-python>=4.2.0",
        "pefile>=2022.5.30",
        "pyelftools>=0.29",
    ],
    "ml": [
        "scikit-learn>=1.0.0",
        "joblib>=1.1.0",
        "numpy>=1.21.0",
        "scipy>=1.7.0",
    ],
    "formats": [
        "pefile>=2022.5.30",
        "pyelftools>=0.29",
        "Pillow>=9.0.0",
    ],
    "output": [
        "tabulate>=0.9.0",
        "colorama>=0.4.4",
    ],
    "dev": [
        "pytest>=7.0.0",
        "pytest-cov>=4.0.0",
        "black>=22.0.0",
        "flake8>=5.0.0",
        "mypy>=0.991",
        "pre-commit>=2.20.0",
    ],
}

# Add 'all' extra that includes everything
extras_require["all"] = list(set(sum(extras_require.values(), [])))

setup(
    name="file-type-identification-tool",
    version="1.0.0",
    author="File Analysis Team",
    author_email="team@fileanalysis.example.com",
    description="Advanced file type identification tool for cybersecurity and digital forensics",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/example/file-type-identification-tool",
    project_urls={
        "Bug Reports": "https://github.com/example/file-type-identification-tool/issues",
        "Source": "https://github.com/example/file-type-identification-tool",
        "Documentation": "https://file-analysis-docs.example.com",
    },
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    package_data={
        "": [
            "data/*.json",
            "data/*.yaml",
            "data/yara_rules/*.yar",
            "data/yara_rules/*.yara",
            "data/ml_models/*.pkl",
            "data/ml_models/*.joblib",
        ]
    },
    include_package_data=True,
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Science/Research",
        "Topic :: Security",
        "Topic :: System :: Forensics",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
        "Environment :: Console",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    extras_require=extras_require,
    entry_points={
        "console_scripts": [
            "file-analyzer=src.main:main",
            "file-type-id=src.main:main",
            "ftid=src.main:main",
        ],
    },
    keywords=[
        "file-analysis",
        "file-type-identification",
        "cybersecurity",
        "digital-forensics",
        "malware-analysis",
        "magic-bytes",
        "entropy-analysis",
        "yara",
        "threat-detection",
        "file-signatures",
    ],
    zip_safe=False,
    platforms=["any"],
    license="MIT",
    test_suite="tests",
    tests_require=[
        "pytest>=7.0.0",
        "pytest-cov>=4.0.0",
        "pytest-mock>=3.8.0",
    ],
    command_options={
        "build_sphinx": {
            "project": ("setup.py", "File Type Identification Tool"),
            "version": ("setup.py", "1.0.0"),
            "release": ("setup.py", "1.0.0"),
            "source_dir": ("setup.py", "docs"),
        }
    },
)
