"""
Machine Learning-based analyzer for the file type identification tool.

This module implements file type classification using machine learning models,
inspired by Google's Magika. It uses byte-level features and structural
characteristics to identify files where signatures might be missing or obfuscated.
"""

import logging
import os
import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import LabelEncoder
    ML_AVAILABLE = True
except ImportError:
    np = None
    RandomForestClassifier = None
    LabelEncoder = None
    ML_AVAILABLE = False

from .base import AnalysisLevel, AnalysisResult, BaseAnalyzer


class MLAnalyzer(BaseAnalyzer):
    """Analyzer using Machine Learning for file type identification."""

    def __init__(self, model_path: Optional[str] = None):
        """
        Initialize ML analyzer.

        Args:
            model_path: Path to pre-trained model file
        """
        super().__init__(
            name="ml_analyzer",
            description="Machine Learning-based file type classification",
            priority=60,  # Run after signatures but before basic heuristics
        )

        self.model_path = model_path
        self.model = None
        self.label_encoder = None
        self.feature_size = 256  # First 256 bytes as features

        if not ML_AVAILABLE:
            self.logger.warning("ML libraries (numpy, scikit-learn) not available - ML analyzer disabled")
            self.enabled = False
        else:
            self._load_model()

    def _load_model(self):
        """Load the ML model and label encoder."""
        if not self.model_path:
            # Look for default model in data directory
            try:
                # Try relative to the package root
                package_root = Path(__file__).parent.parent.parent
                default_path = package_root / "data" / "ml_model.pkl"
                if default_path.exists():
                    self.model_path = str(default_path)
                else:
                    # Try current working directory
                    cwd_path = Path.cwd() / "data" / "ml_model.pkl"
                    if cwd_path.exists():
                        self.model_path = str(cwd_path)
            except Exception:
                pass

        if self.model_path and os.path.exists(self.model_path):
            try:
                with open(self.model_path, "rb") as f:
                    data = pickle.load(f)
                    self.model = data.get("model")
                    self.label_encoder = data.get("label_encoder")
                self.logger.info(f"Loaded ML model from {self.model_path}")
            except Exception as e:
                self.logger.error(f"Failed to load ML model: {e}")
                self.enabled = False
        else:
            self.logger.warning("No ML model found. Analyzer will run in 'learning' mode if configured.")
            # For now, we'll keep it disabled until a model is provided or trained
            self.enabled = False

    def can_analyze(self, file_data: bytes, file_path: str = None) -> bool:
        """Check if analyzer can process the file."""
        return self.enabled and self.model is not None and len(file_data) >= 16

    def analyze(
        self,
        file_data: bytes,
        file_path: str = None,
        analysis_level: AnalysisLevel = AnalysisLevel.STANDARD,
        **kwargs,
    ) -> AnalysisResult:
        """
        Analyze file using ML model.

        Args:
            file_data: Raw file data
            file_path: Optional file path
            analysis_level: Depth of analysis
            **kwargs: Additional parameters

        Returns:
            AnalysisResult with ML classification
        """
        result = AnalysisResult(self.name)

        if not self.can_analyze(file_data, file_path):
            result.add_error("ML model not loaded or insufficient data")
            return result

        try:
            # Extract features (first N bytes)
            features = self._extract_features(file_data)
            
            # Predict
            probas = self.model.predict_proba([features])[0]
            top_idx = np.argsort(probas)[-3:][::-1]  # Top 3
            
            classes = self.label_encoder.inverse_transform(top_idx)
            scores = probas[top_idx]

            if scores[0] > 0.4:  # Threshold for primary identification
                result.set_file_type(
                    classes[0],
                    confidence=float(scores[0])
                )

                # Add top 3 as indicators
                for i in range(len(classes)):
                    result.add_indicator(
                        f"ml_classification_{classes[i].lower().replace(' ', '_')}",
                        float(scores[i]),
                        {"class": classes[i], "probability": float(scores[i])}
                    )
            else:
                result.add_warning("ML classification confidence too low")
                result.raw_data["top_predictions"] = [
                    {"class": str(c), "score": float(s)} for c, s in zip(classes, scores)
                ]

        except Exception as e:
            self.logger.error(f"Error in ML analysis: {e}")
            result.add_error(f"ML analysis failed: {str(e)}")

        return result

    def _extract_features(self, data: bytes) -> List[int]:
        """Extract features from file data."""
        # Use first N bytes, padded with zeros if necessary
        features = list(data[:self.feature_size])
        if len(features) < self.feature_size:
            features.extend([0] * (self.feature_size - len(features)))
        return features

    def get_supported_types(self) -> List[str]:
        """Get list of supported file types from model."""
        if self.label_encoder:
            return list(self.label_encoder.classes_)
        return []

    def get_required_data_size(self) -> int:
        """Get minimum bytes required for analysis."""
        return 16
