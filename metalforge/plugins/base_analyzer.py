"""Base analyzer class for MetalForge analyzers."""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass

@dataclass
class AnalyzerConfig:
    """Configuration for analyzers"""
    focus_areas: Optional[List[str]] = None
    vulnerability_types: Optional[List[str]] = None
    enable_ai_assistance: bool = True

    def __post_init__(self):
        if self.focus_areas is None:
            self.focus_areas = ['security', 'vulnerabilities']
        if self.vulnerability_types is None:
            self.vulnerability_types = ['sqli', 'xss', 'rce', 'lfi', 'csrf']

class BaseAnalyzer:
    """Base class for all analyzers"""
    
    def __init__(self, **kwargs):
        """Initialize with AnalyzerConfig"""
        self.config = AnalyzerConfig(**kwargs)