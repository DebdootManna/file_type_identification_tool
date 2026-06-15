import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, Any

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from src.core.config import get_config
from src.core.analyzer import AnalysisEngine
from src.analyzers.base import AnalysisLevel

app = FastAPI(title="File Type Identification API")

# Enable CORS for Next.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify the Next.js URL
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize the analysis engine
# Configure the global config before initializing the engine
config = get_config()
config.ml.enabled = True
config.security.detect_obfuscation = True
config.yara.enabled = True
config.analysis.calculate_hashes = True

# We'll use a global instance to avoid reloading models/rules on every request
engine = AnalysisEngine()

@app.get("/")
async def root():
    return {"message": "File Type Identification API is running"}

@app.post("/api/analyze")
async def analyze_file(file: UploadFile = File(...)):
    """
    Analyze an uploaded file and return detailed results.
    """
    temp_dir = tempfile.mkdtemp()
    temp_path = Path(temp_dir) / file.filename
    
    try:
        # Save uploaded file to temporary location
        with temp_path.open("wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        # Run analysis
        # Using STANDARD level by default for the web interface
        result = engine.analyze_file(temp_path, analysis_level=AnalysisLevel.STANDARD)
        
        if not result.get("success", False):
            raise HTTPException(status_code=500, detail="Analysis failed")
            
        return result

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        # Clean up temporary file and directory
        if temp_path.exists():
            temp_path.unlink()
        if os.path.exists(temp_dir):
            os.rmdir(temp_dir)

@app.get("/api/stats")
async def get_stats():
    """Get analysis statistics."""
    return engine.get_statistics()

@app.get("/api/analyzers")
async def get_analyzers():
    """Get information about loaded analyzers."""
    return engine.get_analyzer_info()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
