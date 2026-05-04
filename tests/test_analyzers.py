import pytest
from src.core.analyzer import AnalysisEngine
from src.analyzers.base import AnalysisLevel

def test_engine_initialization():
    engine = AnalysisEngine()
    assert engine is not None
    assert len(engine.analyzers) >= 2

def test_magic_bytes_detection():
    engine = AnalysisEngine()
    # Mock PDF data
    data = b"%PDF-1.5\r\n"
    # Create temp file
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pdf") as f:
        f.write(data)
        f.flush()
        result = engine.analyze_file(f.name)
        assert result["summary"]["identified_type"] == "PDF Document"

def test_ml_analyzer():
    engine = AnalysisEngine()
    # Mock ZIP data (starts with PK)
    data = b"PK\x03\x04" + b"\x00" * 256
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".zip") as f:
        f.write(data)
        f.flush()
        result = engine.analyze_file(f.name, ml_analysis=True)
        # Check if ML analyzer ran and produced a result
        assert "ml_analyzer" in result["analyzer_results"]
