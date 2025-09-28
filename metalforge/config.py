# First, update your config.py to fix the missing attributes issue:

"""
METALFORGE AI Configuration Management
Centralized configuration with environment variable support
"""

import os
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from dataclasses import dataclass, field

@dataclass
class AIConfig:
    """AI model configuration"""
    gemini_api_key: Optional[str] = None
    gemma_api_key: Optional[str] = None
    ollama_enabled: bool = True
    ollama_model: str = "qwen2.5-coder:7b"
    ollama_host: str = "http://10.71.61.180:11434"
    confidence_threshold: float = 0.7
    max_tokens: int = 4096
    temperature: float = 0.3
    selected_backend: str = "gemini"  # 'gemini', 'gemma', 'ollama'
    
    def test_model_connectivity(self) -> Tuple[bool, str]:
        """Test if the selected model is accessible and working
        
        Returns:
            Tuple[bool, str]: (success, message)
        """
        test_prompt = "Hello! Please respond with 'OK' to confirm you're working."
        
        try:
            import google.generativeai as genai
            if self.selected_backend == 'gemini':
                if not self.gemini_api_key:
                    return False, "Gemini API key not set"
                genai.configure(api_key=self.gemini_api_key)
                model = genai.GenerativeModel('gemini-pro')
                response = model.generate_content(test_prompt)
                return True, f"Gemini connected successfully: {response.text}"
                
            elif self.selected_backend == 'gemma':
                if not self.gemma_api_key:
                    return False, "Gemma API key not set. Please set GEMMA_API_KEY environment variable or use --api-key"
                genai.configure(api_key=self.gemma_api_key)
                model = genai.GenerativeModel('gemma-3-27b-it')
                response = model.generate_content(test_prompt)
                return True, f"Gemma connected successfully: {response.text}"
                
            elif self.selected_backend == 'ollama':
                import ollama
                response = ollama.chat(model=self.ollama_model, messages=[{'role': 'user', 'content': test_prompt}])
                return True, f"Ollama connected successfully using model {self.ollama_model}: {response['message']['content']}"
                
            return False, f"Unknown backend: {self.selected_backend}"
            
        except Exception as e:
            return False, f"Connection test failed: {str(e)}"
    selected_backend: str = "gemini"  # 'gemini', 'gemma', 'ollama'
    ai_backend: str = "gemini"  # For compatibility with existing code

@dataclass
class AnalysisConfig:
    """Analysis configuration"""
    max_files_per_analysis: int = 1000
    confidence_threshold: int = 60
    enable_parallel_processing: bool = True
    cache_enabled: bool = True
    cache_ttl_hours: int = 24
    detailed_reporting: bool = False
    vulnerability_types: list = field(default_factory=lambda: ['sqli', 'xss', 'rce', 'lfi', 'csrf'])
    focus_areas: list = field(default_factory=lambda: ['sqli', 'xss'])

@dataclass
class OutputConfig:
    """Output configuration"""
    base_dir: str = "metalforge_outputs"
    reports_dir: str = "reports"
    payloads_dir: str = "payloads"
    logs_dir: str = "logs"
    cache_dir: str = "cache"

@dataclass
class SecurityConfig:
    """Security configuration"""
    enable_exploit_generation: bool = True
    enable_waf_bypass: bool = True
    max_payload_variants: int = 10
    verification_scripts: bool = True

@dataclass
class LearningConfig:
    """Learning configuration"""
    enable_learning: bool = True
    learning_rate: float = 0.01
    continuous_improvement: bool = True
    pattern_recognition: bool = True
    adaptive_thresholds: bool = True

@dataclass
class MetalforgeConfig:
    """Main METALFORGE configuration"""
    ai: AIConfig = field(default_factory=AIConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    learning: LearningConfig = field(default_factory=LearningConfig)
    
    def __post_init__(self):
        """Load configuration from environment variables"""
        self._load_from_env()
    
    def _load_from_env(self):
        """Load configuration from environment variables"""
        # AI Configuration
        self.ai.gemini_api_key = os.getenv("GEMINI_API_KEY", self.ai.gemini_api_key)
        self.ai.gemma_api_key = os.getenv("GEMMA_API_KEY", self.ai.gemma_api_key)
        self.ai.ollama_enabled = os.getenv("OLLAMA_ENABLED", "false").lower() == "true"
        self.ai.ollama_model = os.getenv("OLLAMA_MODEL", self.ai.ollama_model)
        self.ai.ollama_host = os.getenv("OLLAMA_HOST", self.ai.ollama_host)
        
        # Analysis Configuration
        self.analysis.max_files_per_analysis = int(os.getenv("MAX_FILES", self.analysis.max_files_per_analysis))
        self.analysis.confidence_threshold = int(os.getenv("CONFIDENCE_THRESHOLD", self.analysis.confidence_threshold))
        self.analysis.cache_enabled = os.getenv("CACHE_ENABLED", "true").lower() == "true"
        
        # Output Configuration
        self.output.base_dir = os.getenv("OUTPUT_DIR", self.output.base_dir)
        
        # Security Configuration
        self.security.enable_exploit_generation = os.getenv("ENABLE_EXPLOITS", "true").lower() == "true"
        
        # Learning Configuration
        self.learning.enable_learning = os.getenv("ENABLE_LEARNING", "true").lower() == "true"

    def get_ai_config(self) -> Dict[str, Any]:
        """Get AI configuration as dictionary"""
        return {
            "gemini_api_key": self.ai.gemini_api_key,
            "gemma_api_key": self.ai.gemma_api_key,
            "ollama_enabled": self.ai.ollama_enabled,
            "ollama_model": self.ai.ollama_model,
            "ollama_host": self.ai.ollama_host,
            "confidence_threshold": self.ai.confidence_threshold,
            "max_tokens": self.ai.max_tokens,
            "temperature": self.ai.temperature,
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key (supports nested keys with dots)"""
        keys = key.split('.')
        value = self
        
        try:
            for k in keys:
                if hasattr(value, k):
                    value = getattr(value, k)
                else:
                    return default
            return value
        except (AttributeError, TypeError):
            return default
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary"""
        return {
            'ai': {
                'gemini_api_key': self.ai.gemini_api_key,
                'gemma_api_key': self.ai.gemma_api_key,
                'ollama_enabled': self.ai.ollama_enabled,
                'ollama_model': self.ai.ollama_model,
                'ollama_host': self.ai.ollama_host,
                'confidence_threshold': self.ai.confidence_threshold,
                'max_tokens': self.ai.max_tokens,
                'temperature': self.ai.temperature,
            },
            'analysis': {
                'max_files_per_analysis': self.analysis.max_files_per_analysis,
                'confidence_threshold': self.analysis.confidence_threshold,
                'enable_parallel_processing': self.analysis.enable_parallel_processing,
                'cache_enabled': self.analysis.cache_enabled,
                'cache_ttl_hours': self.analysis.cache_ttl_hours,
                'detailed_reporting': self.analysis.detailed_reporting,
            },
            'output': {
                'base_dir': self.output.base_dir,
                'reports_dir': self.output.reports_dir,
                'payloads_dir': self.output.payloads_dir,
                'logs_dir': self.output.logs_dir,
                'cache_dir': self.output.cache_dir,
            },
            'security': {
                'enable_exploit_generation': self.security.enable_exploit_generation,
                'enable_waf_bypass': self.security.enable_waf_bypass,
                'max_payload_variants': self.security.max_payload_variants,
                'verification_scripts': self.security.verification_scripts,
            },
            'learning': {
                'enable_learning': self.learning.enable_learning,
                'learning_rate': self.learning.learning_rate,
                'continuous_improvement': self.learning.continuous_improvement,
                'pattern_recognition': self.learning.pattern_recognition,
                'adaptive_thresholds': self.learning.adaptive_thresholds,
            }
        }
    
    def validate(self) -> bool:
        """Validate configuration"""
        if not self.ai.gemini_api_key and not self.ai.ollama_enabled:
            raise ValueError("Either Gemini API key or Ollama must be enabled")
        
        if self.analysis.confidence_threshold < 0 or self.analysis.confidence_threshold > 100:
            raise ValueError("Confidence threshold must be between 0 and 100")
        
        return True

# Global configuration instance
config = MetalforgeConfig()

def get_config() -> MetalforgeConfig:
    """Returns a singleton instance of MetalforgeConfig."""
    return MetalforgeConfig()

def update_config(**kwargs) -> None:
    """Update configuration with new values"""
    global config
    for key, value in kwargs.items():
        if hasattr(config, key):
            setattr(config, key, value)
        else:
            # Handle nested configuration
            for section_name in ['ai', 'analysis', 'output', 'security', 'learning']:
                section = getattr(config, section_name)
                if hasattr(section, key):
                    setattr(section, key, value)
                    break

def create_config_dict(**kwargs) -> Dict[str, Any]:
    """Create a configuration dictionary with optional overrides"""
    base_config = config.to_dict()
    base_config.update(kwargs)
    return base_config