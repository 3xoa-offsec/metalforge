"""
METALFORGE AI - Autonomous Security Research Platform
Version: 1.0.0
Author: 3xoa

A comprehensive PHP vulnerability analysis platform combining static analysis,
semantic understanding, and AI-powered reasoning.
"""

__version__ = "1.0.0"
__author__ = "3xoa"
__email__ = "contact@metalforge.ai"
__description__ = "Autonomous Security Research Platform for PHP Applications"

# Core imports for easy access
from metalforge.core.orchestrator import AnalysisOrchestrator
from metalforge.core.reasoning_engine import ReasoningEngine
from metalforge.core.code_analyzer import PHPMultiLayerAnalyzer
from metalforge.core.exploit_generator import AdaptiveExploitGenerator
from metalforge.core.zero_day_detector import ZeroDayDetectionEngine
from metalforge.core.learning_engine import ContinuousLearningEngine

# Target acquisition
from metalforge.targets.github_cloner import IntelligentRepositoryManager
from metalforge.targets.file_discoverer import AdvancedCodebaseMapper

__all__ = [
    "AnalysisOrchestrator",
    "ReasoningEngine", 
    "PHPMultiLayerAnalyzer",
    "AdaptiveExploitGenerator",
    "ZeroDayDetectionEngine",
    "ContinuousLearningEngine",
    "IntelligentRepositoryManager",
    "AdvancedCodebaseMapper",
]