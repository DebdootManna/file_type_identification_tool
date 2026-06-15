# Gemini CLI - File Type Identification Tool Project Plan

This document tracks the progress, architecture, and roadmap for the "File Type Identification Tool" project.

## Project Vision
An advanced, "vibe-coded" file identification tool that mimics VirusTotal's depth while maintaining the speed of `file` and the intelligence of `magika`. Now featuring a modern web interface for forensic analysis.

## Core Features
- [x] Base Analyzer Framework
- [x] Magic Byte Identification
- [x] Entropy Analysis
- [x] YARA Rule Support (Security Analysis)
- [x] CLI Interface
- [x] ML-based Analysis (Inspired by Magika)
- [x] Advanced Security Obfuscation Detection
- [x] **Next.js GUI Interface**
- [x] **FastAPI Backend Wrapper**
- [x] **Risk Score & Threat Level Assessment**
- [x] Recursive Directory Scanning (CLI)
- [x] Comprehensive Result Formatting (JSON, Table, etc.)
- [x] Automated Threat Update Workflow (GitHub Actions)

## Roadmap

### Phase 1: Research & Baseline (Complete)
- [x] Initialize `.gitignore`
- [x] Research reference tools (`vt-cli`, `magika`, `file`)
- [x] Establish `GEMINI.md` for project management

### Phase 2: Core Enhancements (Complete)
- [x] Implement ML-based analyzer (using scikit-learn)
- [x] Integrate YARA engine into the main `AnalysisEngine`
- [x] Add `ObfuscationAnalyzer` for detecting packed/encoded files

### Phase 3: GUI Conversion (Complete)
- [x] Implement FastAPI backend wrapper (`backend/main.py`)
- [x] Initialize Next.js frontend with Tailwind CSS and Framer Motion
- [x] Create interactive dashboard with "Security Assessment" panel
- [x] Implement separate "Risk Score" and "Identification Confidence" metrics
- [x] Create `start_gui.sh` for easy one-command execution

### Phase 4: Automation & Verification (Complete)
- [x] Create GitHub Actions workflow for signature updates
- [x] Set up environment with `venv` and `requirements.txt`
- [x] Finalize documentation and usage examples

## Architecture Notes
- **Analyzers:** Modular components in `src/analyzers/` inheriting from `BaseAnalyzer`.
- **Security Engines:** Specialized analyzers in `src/security/` providing threat intelligence.
- **Backend (FastAPI):** Bridges the Python core with the web, providing RESTful endpoints.
- **Frontend (Next.js):** Modern React application providing a high-fidelity visual dashboard.
- **Dual-Metrics:** Distinguishes between "What a file is" (Confidence) and "How dangerous it is" (Risk Score).

## Execution Instructions

### CLI Mode
```bash
python3 -m src.main <file_path> --output-format table
```

### GUI Mode
```bash
./start_gui.sh
```
The GUI will be available at **http://localhost:3000**.

## Reference Repositories
- [VirusTotal/vt-cli](https://github.com/VirusTotal/vt-cli): Focus on threat intelligence and YARA.
- [google/magika](https://github.com/google/magika): Focus on ML-based file type detection.
- [file/file](https://github.com/file/file): The gold standard for magic byte signatures.
