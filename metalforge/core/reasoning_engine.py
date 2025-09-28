# metalforge-ai/core/reasoning_engine.py
# Strategic AI Controller for METALFORGE AI  
# Enhanced with Gemma 3 27B, Gemini, and Ollama support
# Advanced AI integration with robust error handling, caching, and rich analytics

import logging
logger = logging.getLogger(__name__)
import os
import json
import time
import hashlib
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from pathlib import Path
import asyncio

# Import AI libraries with fallbacks
try:
    import ollama
    OLLAMA_AVAILABLE = True
    logger.info("✅ Ollama client available")
except ImportError:
    OLLAMA_AVAILABLE = False
    logger.warning("❌ Ollama unavailable - install: pip install ollama")

try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
    logger.info("✅ Google Generative AI available")
except ImportError:
    GEMINI_AVAILABLE = False
    logger.warning("❌ Google Generative AI unavailable - install: pip install google-generativeai")

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.json import JSON
    from rich.syntax import Syntax
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    # Create fallback classes
    class Console:
        def print(self, *args, **kwargs): pass
    class Panel:
        def __init__(self, *args, **kwargs): pass
        @classmethod
        def fit(cls, *args, **kwargs): return cls()
    class Table:
        def __init__(self, *args, **kwargs): pass
        def add_column(self, *args, **kwargs): pass
        def add_row(self, *args, **kwargs): pass

try:
    from metalforge.core.learning_engine import ContinuousLearningEngine
    LEARNING_AVAILABLE = True
except ImportError:
    LEARNING_AVAILABLE = False
    class ContinuousLearningEngine:
        def __init__(self): pass
        async def learn_from_analysis(self, results, feedback): return {}

# Set up logging
logger = logging.getLogger(__name__)

@dataclass
class ReasoningTask:
    """Structured reasoning task for AI analysis"""
    task_id: str
    task_type: str  # strategy, prioritization, failure_analysis, zero_day_analysis
    input_data: Dict[str, Any]
    context: Dict[str, Any]
    priority: int  # 1-10, 10 being highest
    timestamp: datetime

@dataclass
class AnalysisStrategy:
    """Structured analysis strategy configuration"""
    complexity: str  # low, medium, high
    priorities: List[str]
    tool_sequence: List[str]
    focus_areas: List[str]
    risk_assessment: Dict[str, Any]
    estimated_duration: int  # minutes
    resource_allocation: Dict[str, int]

@dataclass
class VulnerabilityPriority:
    """Structured vulnerability prioritization"""
    severity: str  # Critical, High, Medium, Low
    confidence: int  # 0-100
    exploitability: str  # Easy, Moderate, Difficult
    impact: str  # High, Medium, Low
    business_risk: str  # Critical, High, Medium, Low

@dataclass
class FailureAnalysis:
    """AI-powered failure analysis result"""
    failure_type: str
    root_cause: str
    contributing_factors: List[str]
    confidence: float
    suggested_actions: List[str]
    retry_strategy: str
    prevention_measures: List[str]
    learning_recommendations: List[str]
    failure_pattern_id: str

class ReasoningEngine:
    """
    Advanced AI-powered reasoning engine for strategic analysis planning,
    vulnerability prioritization, zero-day detection, and failure analysis.
    Supports Gemma 3 27B, Gemini, and Ollama backends with intelligent fallback.
    """
    
    def __init__(self, api_key: str = None, config: Dict[str, Any] = None, cache_dir: str = "cache/reasoning"):
        """
        Initialize the reasoning engine with support for multiple AI backends.
        
        Args:
            api_key: API key for Google AI services (works for both Gemma and Gemini)
            config: Configuration dictionary with AI backend and other settings
            cache_dir: Directory for caching analysis results
        """
        self.console = Console() if RICH_AVAILABLE else Console()
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        
        # Store configuration with defaults
        self.config = {
            'ai_backend': 'auto',  # auto, gemma, gemini, ollama
            'temperature': 0.7,
            'max_tokens': 4096,  # Increased for Gemma 3 27B
            'enable_learning': True,
            'ollama_host': 'http://localhost:11434',
            'cache_enabled': True,
            'timeout': 30
        }
        
        # Update with user config
        if config:
            self.config.update(config)
            
        self.api_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        
        # Task queue for AI reasoning
        self.reasoning_queue = []
        self.active_tasks = {}
        
        # Initialize continuous learning if enabled
        self.learning_engine = None
        if LEARNING_AVAILABLE and self.config.get('enable_learning', True):
            try:
                self.learning_engine = ContinuousLearningEngine()
            except Exception as e:
                logger.warning(f"Failed to initialize learning engine: {e}")
        
        # Get the selected backend from config with fallback logic
        self.selected_backend = self.config.get('ai_backend', 'auto').lower()
        
        # Initialize AI backends
        self.gemini_available = False
        self.gemma_available = False
        self.ollama_available = False
        self.active_backend = None
        
        # Auto-detect best available backend if auto mode
        if self.selected_backend == 'auto':
            self._auto_detect_backend()
        else:
            self._initialize_selected_backend()
        
        # Display backend status
        self._display_backend_status()
        
        logger.info(f"Reasoning engine initialized with backend: {self.active_backend}")

    def _auto_detect_backend(self):
        """Auto-detect and initialize the best available backend"""
        # Priority: Gemma 3 27B first, then Gemini, then Ollama
        backends_priority = ['gemma', 'gemini', 'ollama']
        
        for backend in backends_priority:
            if backend == 'gemma' and self._initialize_gemma():
                self.selected_backend = 'gemma'
                self.active_backend = 'gemma'
                logger.info("🎯 Selected Gemma 3 27B as primary backend")
                break
            elif backend == 'gemini' and self._initialize_gemini():
                self.selected_backend = 'gemini'
                self.active_backend = 'gemini'
                logger.info("🎯 Selected Gemini as primary backend")
                break
            elif backend == 'ollama' and self._initialize_ollama():
                self.selected_backend = 'ollama'
                self.active_backend = 'ollama'
                logger.info("🎯 Selected Ollama as primary backend")
                break
        
        if not self.active_backend:
            logger.warning("No AI backend available - running in fallback mode")
            self.active_backend = 'fallback'

    def _initialize_selected_backend(self):
        """Initialize the specifically selected backend"""
        if self.selected_backend == 'gemma':
            success = self._initialize_gemma()
            if success:
                self.active_backend = 'gemma'
            else:
                logger.warning("Gemma initialization failed, falling back to auto-detection")
                self._auto_detect_backend()
        elif self.selected_backend == 'gemini':
            success = self._initialize_gemini()
            if success:
                self.active_backend = 'gemini'
            else:
                logger.warning("Gemini initialization failed, falling back to auto-detection")
                self._auto_detect_backend()
        elif self.selected_backend == 'ollama':
            success = self._initialize_ollama()
            if success:
                self.active_backend = 'ollama'
            else:
                logger.warning("Ollama initialization failed, falling back to auto-detection")
                self._auto_detect_backend()
        else:
            logger.warning(f"Unknown backend '{self.selected_backend}', using auto-detection")
            self._auto_detect_backend()

    def _initialize_gemma(self) -> bool:
        """Initialize Gemma 3 27B backend using Google's API"""
        if not GEMINI_AVAILABLE:
            logger.warning("Google Generative AI not available - required for Gemma")
            return False
            
        if not self.api_key:
            # Try to get from environment
            self.api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
            if not self.api_key:
                logger.warning("Google API key not provided for Gemma")
                return False
        
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            
            # Try Gemma 3 27B model specifically
            gemma_models = [
                'gemma-3-27b-it',  # Primary Gemma 3 27B model
                'gemma-2-27b-it',  # Fallback Gemma 2 27B
                'gemma-2-9b-it',   # Smaller fallback
                'gemma-3-9b-it',   # Gemma 3 9B fallback
                'models/gemma-3-27b-it'
            ]
            
            for model_name in gemma_models:
                try:
                    logger.info(f"🔄 Attempting to initialize Gemma model: {model_name}")
                    
                    # Use the proper GenerativeModel for Gemma
                    self.gemma_model = genai.GenerativeModel(model_name)
                    
                    # Test with a simple prompt
                    test_prompt = "You are Gemma. Respond with 'G3-27B-READY' if you're working correctly."
                    response = self.gemma_model.generate_content(test_prompt)
                    
                    if response and response.text and 'G3-27B-READY' in response.text.upper():
                        self.gemma_available = True
                        logger.info(f"✅ Gemma 3 27B initialized successfully with model: {model_name}")
                        
                        # Set safety settings for security analysis context
                        self.gemma_safety_settings = [
                            {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"}
                        ]
                        
                        # Set generation config for Gemma
                        self.gemma_generation_config = {
                            "temperature": self.config.get('temperature', 0.7),
                            "max_output_tokens": self.config.get('max_tokens', 4096),
                            "top_p": 0.9,
                            "top_k": 40
                        }
                        
                        return True
                    else:
                        logger.debug(f"Gemma model {model_name} test failed - wrong response")
                        
                except Exception as model_error:
                    logger.debug(f"Gemma model {model_name} failed: {model_error}")
                    continue
            
            logger.error("❌ No working Gemma 3 27B model found. Please check model availability.")
            return False
            
        except Exception as e:
            logger.error(f"❌ Gemma initialization failed: {str(e)}")
            return False

    def _initialize_gemini(self) -> bool:
        """Initialize Gemini backend"""
        if not GEMINI_AVAILABLE:
            logger.warning("Gemini not available - required library missing")
            return False
            
        if not self.api_key:
            # Try to get from environment
            self.api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
            if not self.api_key:
                logger.warning("Gemini API key not provided and environment variable not set")
                return False
        
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            
            # Try different Gemini models
            gemini_models = ['gemini-pro', 'gemini-1.0-pro', 'models/gemini-pro']
            self.gemini_model = None
            
            for model_name in gemini_models:
                try:
                    self.gemini_model = genai.GenerativeModel(model_name)
                    # Test with a simple prompt
                    response = self.gemini_model.generate_content("Test")
                    if response and response.text:
                        logger.info(f"✅ Gemini initialized with model: {model_name}")
                        self.gemini_available = True
                        
                        # Set safety settings
                        self.gemini_safety_settings = [
                            {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
                            {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"}
                        ]
                        
                        self.gemini_generation_config = {
                            "temperature": self.config.get('temperature', 0.7),
                            "max_output_tokens": self.config.get('max_tokens', 2048),
                            "top_p": 0.8,
                            "top_k": 40
                        }
                        
                        return True
                except Exception as e:
                    logger.debug(f"Gemini model {model_name} failed: {e}")
                    continue
            
            logger.error("No working Gemini model found")
            return False
            
        except Exception as e:
            logger.error(f"Gemini initialization failed: {str(e)}")
            return False

    def _initialize_ollama(self) -> bool:
        """Initialize Ollama backend"""
        if not OLLAMA_AVAILABLE:
            logger.warning("Ollama not available - required library missing")
            return False
            
        try:
            host = self.config.get('ollama_host', 'http://localhost:11434')
            self.ollama_client = ollama.Client(host=host)
            
            # Test connection and get available models
            models = self.ollama_client.list()
            available_models = [model['name'] for model in models.get('models', [])]
            
            # Look for Gemma models first, then other models
            preferred_models = [
                'gemma2:27b', 'gemma2:7b', 'gemma:7b',  # Gemma models
                'llama2:7b', 'codellama:7b',            # Fallback models
                'llama2', 'codellama'                   # Generic models
            ]
            
            self.ollama_model = None
            for model in preferred_models:
                if model in available_models:
                    self.ollama_model = model
                    break
            
            if not self.ollama_model and available_models:
                self.ollama_model = available_models[0]  # Use first available model
            
            if self.ollama_model:
                self.ollama_available = True
                logger.info(f"✅ Ollama initialized with model: {self.ollama_model}")
                return True
            else:
                logger.warning("No Ollama models available")
                return False
                
        except Exception as e:
            logger.error(f"Ollama initialization failed: {str(e)}")
            return False

    def _display_backend_status(self):
        """Display backend status in console"""
        if not RICH_AVAILABLE:
            logger.info(f"Active AI backend: {self.active_backend}")
            return
            
        status_table = Table(show_header=False, box=None)
        status_table.add_column("Backend", style="bold cyan")
        status_table.add_column("Status", style="white")
        
        backends = [
            ("Gemma 3 27B", self.gemma_available),
            ("Gemini", self.gemini_available),
            ("Ollama", self.ollama_available)
        ]
        
        for name, available in backends:
            status = "✅ READY" if available else "❌ UNAVAILABLE"
            color = "green" if available else "red"
            if name == "Gemma 3 27B" and available:
                status = "🚀 READY (PREFERRED)"
                color = "bright_green"
            status_table.add_row(name, f"[{color}]{status}[/{color}]")
        
        self.console.print(Panel(
            status_table,
            title=f"[bold magenta]AI Backend Status[/bold magenta] (Active: {self.get_active_backend_info()})",
            border_style="blue"
        ))

    def get_active_backend_info(self) -> str:
        """Get information about the currently active AI backend."""
        if self.active_backend == 'gemma' and self.gemma_available:
            return "Gemma 3 27B"
        elif self.active_backend == 'gemini' and self.gemini_available:
            return "Gemini Pro"
        elif self.active_backend == 'ollama' and self.ollama_available:
            return f"Ollama ({self.ollama_model})"
        elif self.active_backend == 'fallback':
            return "Fallback (Rule-based)"
        else:
            return "None"

    async def analyze_repository_strategy(
        self,
        repo_url: str,
        language: str = "php",
        framework: Optional[str] = None,
        focus: Optional[List[str]] = None,
        research_mode: bool = False,
        app_map: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        Generate comprehensive analysis strategy using AI reasoning.
        
        Args:
            repo_url: GitHub repository URL
            language: Primary programming language
            framework: Detected framework (Laravel, WordPress, etc.)
            focus: Vulnerability types to prioritize
            research_mode: Enable detailed research analysis
            app_map: Codebase structure mapping
            
        Returns:
            Detailed analysis strategy with priorities and resource allocation
        """
        logger.info(f"🔍 Generating AI-powered analysis strategy for {repo_url}")
        
        cache_key = self._generate_cache_key("strategy", {
            "repo_url": repo_url,
            "language": language,
            "framework": framework,
            "focus": focus,
            "research_mode": research_mode
        })
        
        # Check cache first
        cached_strategy = self._get_cached_response(cache_key)
        if cached_strategy:
            logger.info("📚 Using cached analysis strategy")
            return cached_strategy
        
        try:
            start_time = time.time()
            
            # Prepare context-rich prompt
            prompt = self._build_strategy_prompt(repo_url, language, framework, focus, research_mode, app_map)
            
            # Generate AI response based on active backend
            response_text = await self._call_ai_with_retry(prompt, max_retries=3)
            
            # Parse and validate strategy  
            strategy = self._parse_strategy_response(response_text, focus, research_mode)
            
            # Enhance with technical details
            enhanced_strategy = self._enhance_strategy_with_technical_details(strategy, app_map)
            
            duration = time.time() - start_time
            
            # Cache the successful response
            self._cache_response(cache_key, enhanced_strategy)
            
            logger.info(f"✅ Analysis strategy generated in {duration:.2f}s using {self.get_active_backend_info()}")
            
            if RICH_AVAILABLE:
                self._display_strategy_summary(enhanced_strategy)
            
            return enhanced_strategy
            
        except Exception as e:
            logger.error(f"Strategy generation failed: {str(e)}")
            fallback_strategy = self._create_fallback_strategy(focus, research_mode, app_map)
            if RICH_AVAILABLE:
                self.console.print(f"[yellow]⚠[/yellow] Using fallback strategy due to AI error")
            return fallback_strategy

    async def _call_ai_with_retry(self, prompt: str, max_retries: int = 3) -> str:
        """Call available AI backend with retry logic and async support"""
        
        for attempt in range(max_retries):
            try:
                if self.active_backend == 'gemma' and self.gemma_available:
                    return await self._call_gemma_async(prompt)
                elif self.active_backend == 'gemini' and self.gemini_available:
                    return await self._call_gemini_async(prompt)
                elif self.active_backend == 'ollama' and self.ollama_available:
                    return await self._call_ollama_async(prompt)
                else:
                    # Fallback to rule-based response
                    return self._generate_fallback_response(prompt)
                    
            except Exception as e:
                if attempt == max_retries - 1:
                    logger.error(f"All AI backends failed after {max_retries} attempts")
                    raise e
                
                wait_time = 2 ** attempt  # Exponential backoff
                logger.warning(f"AI call failed (attempt {attempt + 1}), retrying in {wait_time}s...")
                await asyncio.sleep(wait_time)
                
                # Try to switch to fallback backend if primary fails
                if attempt == 1:  # On second failure, try fallback
                    self._try_fallback_backend()

    def _try_fallback_backend(self):
        """Try to switch to a fallback backend"""
        if self.active_backend == 'gemma':
            if self.gemini_available:
                self.active_backend = 'gemini'
                logger.info("🔄 Switched from Gemma to Gemini backend")
            elif self.ollama_available:
                self.active_backend = 'ollama'
                logger.info("🔄 Switched from Gemma to Ollama backend")
        elif self.active_backend == 'gemini':
            if self.ollama_available:
                self.active_backend = 'ollama'
                logger.info("🔄 Switched from Gemini to Ollama backend")

    async def _call_gemma_async(self, prompt: str) -> str:
        """Async Gemma 3 27B call using Google's API"""
        try:
            if not hasattr(self, 'gemma_model') or not self.gemma_available:
                raise RuntimeError("Gemma not properly initialized")
            
            # Rate limiting
            await asyncio.sleep(2)
            
            response = self.gemma_model.generate_content(
                prompt,
                safety_settings=getattr(self, 'gemma_safety_settings', None),
                generation_config=getattr(self, 'gemma_generation_config', {
                    "temperature": 0.7,
                    "max_output_tokens": 4096,
                    "top_p": 0.9,
                    "top_k": 40
                })
            )
            
            if response and response.text:
                return response.text
            else:
                raise ValueError("Empty response from Gemma")
                
        except Exception as e:
            logger.error(f"Gemma API call failed: {e}")
            # Fallback to Gemini if available
            if self.gemini_available:
                logger.info("🔄 Falling back to Gemini from Gemma")
                return await self._call_gemini_async(prompt)
            raise

    async def _call_gemini_async(self, prompt: str) -> str:
        """Async Gemini API call with proper rate limiting"""
        try:
            # Rate limiting for free tier
            await asyncio.sleep(2)
            
            response = self.gemini_model.generate_content(
                prompt,
                safety_settings=getattr(self, 'gemini_safety_settings', None),
                generation_config=getattr(self, 'gemini_generation_config', {
                    "temperature": 0.7,
                    "max_output_tokens": 2048,
                    "top_p": 0.8,
                    "top_k": 40
                })
            )
            
            if response and response.text:
                return response.text
            else:
                raise ValueError("Empty response from Gemini")
                
        except Exception as e:
            logger.error(f"Gemini API call failed: {e}")
            raise

    async def _call_ollama_async(self, prompt: str) -> str:
        """Async Ollama call with retry logic"""
        try:
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: self.ollama_client.generate(
                    model=self.ollama_model,
                    prompt=prompt,
                    options={
                        'temperature': self.config.get('temperature', 0.7),
                        'num_predict': self.config.get('max_tokens', 2048),
                        'top_p': 0.8,
                        'top_k': 40
                    }
                )
            )
            
            if response and 'response' in response:
                return response['response']
            else:
                raise ValueError("Invalid Ollama response format")
                
        except Exception as e:
            logger.error(f"Ollama call failed: {e}")
            raise

    def _generate_fallback_response(self, prompt: str) -> str:
        """Generate fallback response when no AI backend is available"""
        logger.warning("Using fallback rule-based response generator")
        
        # Simple rule-based response based on prompt content
        if "analysis strategy" in prompt.lower():
            return json.dumps({
                "complexity": "medium",
                "priorities": ["entry_points", "user_input_handling", "database_interactions"],
                "tool_sequence": ["static_analysis", "semantic_analysis", "context_analysis"],
                "focus_areas": ["sql_injection", "xss"],
                "risk_assessment": {
                    "data_exposure_risk": "high",
                    "authentication_risk": "medium"
                },
                "estimated_duration_minutes": 45,
                "resource_allocation": {
                    "static_analysis": 40,
                    "semantic_analysis": 30,
                    "context_analysis": 30
                },
                "fallback_generated": True
            })
        else:
            return json.dumps({"response": "Fallback response - AI backends unavailable", "fallback": True})

    def _build_strategy_prompt(
        self, 
        repo_url: str, 
        language: str, 
        framework: Optional[str], 
        focus: List[str], 
        research_mode: bool,
        app_map: Optional[Dict]
    ) -> str:
        """Build comprehensive prompt for analysis strategy generation."""
        
        app_context = ""
        if app_map:
            app_context = f"""
            APPLICATION CONTEXT:
            - Framework: {app_map.get('framework', 'Unknown')}
            - File Count: {app_map.get('file_count', 0)}
            - Entry Points: {len(app_map.get('entry_points', []))}
            - Database Usage: {app_map.get('database_usage', 'Unknown')}
            """
        
        return f"""
        You are METALFORGE AI, an advanced autonomous security analysis platform.
        Generate a comprehensive security analysis strategy for the following target:

        TARGET REPOSITORY: {repo_url}
        PRIMARY LANGUAGE: {language}
        FRAMEWORK: {framework or 'Generic PHP'}
        FOCUS VULNERABILITIES: {', '.join(focus) if focus else 'All common vulnerabilities'}
        RESEARCH MODE: {research_mode}
        {app_context}

        STRATEGY REQUIREMENTS:
        1. Complexity Assessment (low/medium/high)
        2. Analysis Priorities (entry points, dangerous functions, data flows)
        3. Tool Execution Sequence (static → semantic → contextual → architectural)
        4. Risk-Based Resource Allocation
        5. Estimated Analysis Duration
        6. Focus Areas Based on Framework and Vulnerability Types

        EXPECTED OUTPUT FORMAT (JSON):
        {{
            "complexity": "medium",
            "priorities": ["entry_points", "user_input_handling", "database_interactions"],
            "tool_sequence": ["static_analysis", "semantic_analysis", "context_analysis"],
            "focus_areas": ["sql_injection", "xss"],
            "risk_assessment": {{
                "data_exposure_risk": "high",
                "authentication_risk": "medium"
            }},
            "estimated_duration_minutes": 45,
            "resource_allocation": {{
                "static_analysis": 40,
                "semantic_analysis": 30,
                "context_analysis": 30
            }}
        }}

        Important: Be specific to {framework or 'PHP'} applications and focus on {', '.join(focus) if focus else 'common vulnerabilities'}.
        Return only valid JSON, no additional text.
        """

    def _parse_strategy_response(self, response_text: str, focus: List[str], research_mode: bool) -> Dict[str, Any]:
        """Parse and validate AI strategy response."""
        try:
            # Extract JSON from response
            json_str = self._extract_json_from_text(response_text)
            strategy = json.loads(json_str)
            
            # Validate required fields
            required_fields = ["complexity", "priorities", "tool_sequence", "focus_areas"]
            for field in required_fields:
                if field not in strategy:
                    raise ValueError(f"Missing required field: {field}")
            
            # Set defaults for optional fields
            strategy.setdefault("risk_assessment", {})
            strategy.setdefault("estimated_duration_minutes", 30)
            strategy.setdefault("resource_allocation", {})
            strategy["research_mode"] = research_mode
            
            return strategy
            
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"Failed to parse AI strategy response: {str(e)}")
            raise ValueError(f"Invalid strategy response format: {str(e)}")

    def _extract_json_from_text(self, text: str) -> str:
        """Extract JSON string from AI response text."""
        # Look for JSON code blocks
        if '```json' in text:
            start = text.find('```json') + 7
            end = text.find('```', start)
            return text[start:end].strip()
        elif '```' in text:
            start = text.find('```') + 3
            end = text.find('```', start)
            return text[start:end].strip()
        else:
            # Assume the entire response is JSON
            return text.strip()

    def _enhance_strategy_with_technical_details(self, strategy: Dict, app_map: Optional[Dict]) -> Dict:
        """Enhance AI strategy with technical specifics."""
        
        # Framework-specific enhancements
        if app_map and app_map.get('framework'):
            framework = app_map['framework'].lower()
            
            if 'laravel' in framework:
                strategy['framework_specific'] = {
                    'eloquent_orm_checks': True,
                    'middleware_analysis': True,
                    'blade_templating': True
                }
            elif 'wordpress' in framework:
                strategy['framework_specific'] = {
                    'plugin_vulnerability_check': True,
                    'theme_analysis': True,
                    'wp_config_review': True
                }
        
        # Add technical depth
        strategy['technical_approach'] = {
            'deep_code_analysis': True,
            'data_flow_tracking': True,
            'authentication_bypass_testing': True,
            'input_validation_audit': True
        }
        
        return strategy

    def _create_fallback_strategy(self, focus: List[str], research_mode: bool, app_map: Optional[Dict]) -> Dict:
        """Create fallback strategy when AI fails."""
        logger.info("Creating fallback analysis strategy")
        
        return {
            "complexity": "medium",
            "priorities": ["entry_points", "user_input_handling", "authentication", "data_validation"],
            "tool_sequence": ["static_analysis", "semantic_analysis", "context_analysis"],
            "focus_areas": focus or ["sql_injection", "xss", "rce"],
            "risk_assessment": {
                "data_exposure_risk": "medium",
                "authentication_risk": "medium"
            },
            "estimated_duration_minutes": 30,
            "resource_allocation": {
                "static_analysis": 50,
                "semantic_analysis": 30,
                "context_analysis": 20
            },
            "research_mode": research_mode,
            "fallback_strategy": True
        }

    def _display_strategy_summary(self, strategy: Dict):
        """Display strategy summary in rich format."""
        if not RICH_AVAILABLE:
            return
            
        table = Table(title="🎯 AI-Generated Analysis Strategy", show_header=True, header_style="bold magenta")
        table.add_column("Component", style="cyan")
        table.add_column("Details", style="white")
        
        table.add_row("Complexity", strategy.get('complexity', 'Unknown'))
        table.add_row("Priorities", ', '.join(strategy.get('priorities', [])))
        table.add_row("Tool Sequence", ' → '.join(strategy.get('tool_sequence', [])))
        table.add_row("Focus Areas", ', '.join(strategy.get('focus_areas', [])))
        table.add_row("Est. Duration", f"{strategy.get('estimated_duration_minutes', 0)} minutes")
        
        self.console.print(table)

    def _generate_cache_key(self, operation: str, data: Dict) -> str:
        """Generate cache key from operation and data."""
        data_str = json.dumps(data, sort_keys=True)
        return hashlib.md5(f"{operation}:{data_str}".encode()).hexdigest()

    def _get_cached_response(self, cache_key: str) -> Optional[Any]:
        """Retrieve cached response if valid."""
        if not self.config.get('cache_enabled', True):
            return None
            
        cache_file = self.cache_dir / f"{cache_key}.json"
        
        if cache_file.exists():
            try:
                with open(cache_file, 'r') as f:
                    cached_data = json.load(f)
                
                # Check if cache is fresh (24 hours)
                cache_time = cached_data.get('timestamp', 0)
                if time.time() - cache_time < 86400:  # 24 hours
                    return cached_data['response']
            except Exception as e:
                logger.warning(f"Cache read failed: {e}")
        
        return None

    def _cache_response(self, cache_key: str, response: Any):
        """Cache AI response with timestamp."""
        if not self.config.get('cache_enabled', True):
            return
            
        cache_file = self.cache_dir / f"{cache_key}.json"
        cache_data = {
            'timestamp': time.time(),
            'response': response,
            'backend': self.active_backend
        }
        
        try:
            with open(cache_file, 'w') as f:
                json.dump(cache_data, f)
        except Exception as e:
            logger.warning(f"Cache write failed: {e}")

    async def analyze_failure_with_ai(self, component: str, error: Exception, 
                                    context: Dict[str, Any]) -> FailureAnalysis:
        """
        Analyze component failures using AI reasoning to provide actionable insights.
        
        Args:
            component: Component that failed
            error: Exception that occurred
            context: Failure context
            
        Returns:
            Detailed failure analysis with AI insights
        """
        logger.info(f"🤖 Analyzing failure in component: {component}")
        
        try:
            prompt = self._build_failure_analysis_prompt(component, error, context)
            response_text = await self._call_ai_with_retry(prompt)
            
            analysis = self._parse_failure_analysis_response(response_text)
            
            # Display failure analysis in CLI
            if RICH_AVAILABLE:
                self._display_failure_analysis_cli(analysis, component)
            
            # Learn from this failure for future prevention
            if self.learning_engine:
                await self.learning_engine.learn_from_analysis(
                    {"failure": analysis.__dict__, "context": context},
                    {"type": "failure_analysis"}
                )
            
            return analysis
            
        except Exception as e:
            logger.error(f"AI failure analysis failed: {str(e)}")
            return self._create_fallback_failure_analysis(component, error)

    def _build_failure_analysis_prompt(self, component: str, error: Exception, context: Dict[str, Any]) -> str:
        """Build prompt for AI-powered failure analysis"""
        
        error_type = type(error).__name__
        error_message = str(error)
        
        return f"""
        Analyze this failure in a security analysis system and provide actionable insights:

        FAILURE DETAILS:
        - Component: {component}
        - Error Type: {error_type}
        - Error Message: {error_message}
        - Context: {json.dumps(context, indent=2)}

        Provide a JSON response with:
        - root_cause: Primary reason for failure
        - failure_type: Configuration/Resource/Logic/External
        - suggested_actions: List of specific actions to resolve
        - retry_strategy: immediate/backoff/manual/skip
        - prevention_measures: How to prevent this in future
        - confidence: 0.0-1.0

        Return only valid JSON.
        """

    def _parse_failure_analysis_response(self, response_text: str) -> FailureAnalysis:
        """Parse AI response for failure analysis"""
        try:
            json_str = self._extract_json_from_text(response_text)
            analysis_data = json.loads(json_str)
            
            return FailureAnalysis(
                failure_type=analysis_data.get("failure_type", "Unknown"),
                root_cause=analysis_data.get("root_cause", "Unable to determine"),
                contributing_factors=analysis_data.get("contributing_factors", []),
                confidence=analysis_data.get("confidence", 0.5),
                suggested_actions=analysis_data.get("suggested_actions", []),
                retry_strategy=analysis_data.get("retry_strategy", "manual"),
                prevention_measures=analysis_data.get("prevention_measures", []),
                learning_recommendations=analysis_data.get("learning_recommendations", []),
                failure_pattern_id=hashlib.md5(f"{response_text}{datetime.now()}".encode()).hexdigest()[:8]
            )
            
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"Failed to parse failure analysis response: {str(e)}")
            return self._create_fallback_failure_analysis("unknown", Exception("Parse error"))

    def _create_fallback_failure_analysis(self, component: str, error: Exception) -> FailureAnalysis:
        """Create fallback failure analysis when AI fails"""
        return FailureAnalysis(
            failure_type="Unknown",
            root_cause=f"Component {component} failed with {type(error).__name__}",
            contributing_factors=["AI analysis unavailable", "Manual investigation required"],
            confidence=0.3,
            suggested_actions=[
                "Check component logs for detailed error information",
                "Verify system resources and dependencies",
                "Review component configuration"
            ],
            retry_strategy="manual",
            prevention_measures=[
                "Implement better error handling",
                "Add monitoring and alerting",
                "Regular system health checks"
            ],
            learning_recommendations=[
                "Analyze failure patterns for prevention",
                "Improve error handling mechanisms",
                "Add predictive failure detection"
            ],
            failure_pattern_id=hashlib.md5(f"{component}{error}{datetime.now()}".encode()).hexdigest()[:8]
        )

    def _display_failure_analysis_cli(self, analysis: FailureAnalysis, component: str):
        """Display failure analysis in CLI with rich formatting"""
        if not RICH_AVAILABLE:
            return
            
        table = Table(title=f"🤖 AI Failure Analysis: {component}", show_header=True, header_style="bold red")
        table.add_column("Aspect", style="cyan")
        table.add_column("Analysis", style="white")
        
        table.add_row("Root Cause", analysis.root_cause)
        table.add_row("Failure Type", analysis.failure_type)
        table.add_row("Confidence", f"{analysis.confidence:.2f}")
        table.add_row("Retry Strategy", analysis.retry_strategy)
        
        self.console.print(table)
        
        # Display suggested actions
        if analysis.suggested_actions:
            actions_panel = Panel.fit(
                "\n".join([f"• {action}" for action in analysis.suggested_actions[:3]]),
                title="🔧 Suggested Actions",
                border_style="yellow"
            )
            self.console.print(actions_panel)

    def prioritize_vulnerabilities(
        self, 
        findings: List[Dict], 
        context: Optional[Dict] = None
    ) -> List[Dict]:
        """
        AI-powered vulnerability prioritization with risk assessment.
        
        Args:
            findings: Raw vulnerability findings from analyzers
            context: Additional context (application type, data sensitivity, etc.)
            
        Returns:
            Prioritized findings with enhanced risk assessment
        """
        if not findings:
            logger.info("📊 No findings to prioritize")
            return []
        
        logger.info(f"📊 Prioritizing {len(findings)} vulnerabilities using AI")
        
        cache_key = self._generate_cache_key("prioritization", {
            "findings_count": len(findings),
            "findings_hash": hashlib.md5(str(findings).encode()).hexdigest()[:16]
        })
        
        # Check cache
        cached_prioritization = self._get_cached_response(cache_key)
        if cached_prioritization:
            logger.info("📚 Using cached prioritization")
            return cached_prioritization
        
        try:
            start_time = time.time()
            
            # Prepare detailed prompt for prioritization
            prompt = self._build_prioritization_prompt(findings, context)
            
            # Generate AI response
            response_text = asyncio.run(self._call_ai_with_retry(prompt, max_retries=2))
            
            # Parse and validate prioritization
            prioritized_findings = self._parse_prioritization_response(response_text, findings)
            
            # Enhance with risk scores
            enhanced_findings = self._enhance_findings_with_risk_scores(prioritized_findings, context)
            
            duration = time.time() - start_time
            
            # Cache results
            self._cache_response(cache_key, enhanced_findings)
            
            logger.info(f"✅ Prioritized {len(enhanced_findings)} findings in {duration:.2f}s")
            
            if RICH_AVAILABLE:
                self._display_prioritization_summary(enhanced_findings)
            
            return enhanced_findings
            
        except Exception as e:
            logger.error(f"Vulnerability prioritization failed: {str(e)}")
            fallback_prioritized = self._create_fallback_prioritization(findings)
            if RICH_AVAILABLE:
                self.console.print(f"[yellow]⚠[/yellow] Using fallback prioritization due to AI error")
            return fallback_prioritized

    def _build_prioritization_prompt(self, findings: List[Dict], context: Optional[Dict]) -> str:
        """Build detailed prompt for vulnerability prioritization."""
        
        context_info = ""
        if context:
            context_info = f"""
            APPLICATION CONTEXT:
            - Type: {context.get('app_type', 'Unknown')}
            - Data Sensitivity: {context.get('data_sensitivity', 'Unknown')}
            - User Base: {context.get('user_base', 'Unknown')}
            """
        
        return f"""
        Prioritize these security vulnerabilities by severity, exploitability, and business impact:

        {context_info}
        
        VULNERABILITIES:
        {json.dumps(findings, indent=2)}
        
        Return a JSON array where each item has:
        - original_finding: the original finding
        - severity: Critical/High/Medium/Low
        - confidence: 0-100
        - exploitability: Easy/Moderate/Difficult
        - impact: High/Medium/Low
        - business_risk: Critical/High/Medium/Low
        - priority_score: 0-100
        - remediation_urgency: Immediate/High/Medium/Low

        Return only valid JSON array.
        """

    def _parse_prioritization_response(self, response_text: str, original_findings: List[Dict]) -> List[Dict]:
        """Parse and validate AI prioritization response."""
        try:
            json_str = self._extract_json_from_text(response_text)
            prioritized_findings = json.loads(json_str)
            
            if not isinstance(prioritized_findings, list):
                raise ValueError("Prioritization response must be a list")
            
            # Validate structure
            for finding in prioritized_findings:
                if "original_finding" not in finding:
                    raise ValueError("Each finding must include original_finding")
            
            return prioritized_findings
            
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"Failed to parse AI prioritization response: {str(e)}")
            raise ValueError(f"Invalid prioritization response format: {str(e)}")

    def _enhance_findings_with_risk_scores(self, findings: List[Dict], context: Optional[Dict]) -> List[Dict]:
        """Enhance findings with calculated risk scores."""
        
        for finding in findings:
            # Calculate priority score (0-100)
            severity_score = {
                'Critical': 100, 'High': 75, 'Medium': 50, 'Low': 25
            }.get(finding.get('severity', 'Medium'), 50)
            
            exploitability_score = {
                'Easy': 100, 'Moderate': 66, 'Difficult': 33
            }.get(finding.get('exploitability', 'Moderate'), 50)
            
            confidence_score = finding.get('confidence', 50)
            
            # Weighted average
            priority_score = int(
                (severity_score * 0.4) + 
                (exploitability_score * 0.3) + 
                (confidence_score * 0.3)
            )
            
            finding['priority_score'] = priority_score
            
            # Determine remediation urgency
            if priority_score >= 80:
                finding['remediation_urgency'] = 'Immediate'
            elif priority_score >= 60:
                finding['remediation_urgency'] = 'High'
            elif priority_score >= 40:
                finding['remediation_urgency'] = 'Medium'
            else:
                finding['remediation_urgency'] = 'Low'
        
        # Sort by priority score
        return sorted(findings, key=lambda x: x.get('priority_score', 0), reverse=True)

    def _create_fallback_prioritization(self, findings: List[Dict]) -> List[Dict]:
        """Create fallback prioritization when AI fails."""
        logger.info("Creating fallback vulnerability prioritization")
        
        prioritized = []
        for finding in findings:
            # Simple heuristic-based prioritization
            severity = finding.get('severity', 'Medium')
            confidence = finding.get('confidence', 50)
            
            # Basic risk scoring
            if severity == 'Critical':
                priority_score = 90 + min(10, confidence // 10)
            elif severity == 'High':
                priority_score = 70 + min(20, confidence // 5)
            elif severity == 'Medium':
                priority_score = 50 + min(20, confidence // 5)
            else:
                priority_score = 30 + min(20, confidence // 5)
            
            prioritized.append({
                "original_finding": finding,
                "severity": severity,
                "confidence": confidence,
                "exploitability": "Moderate",
                "impact": "Medium",
                "business_risk": severity,
                "priority_score": priority_score,
                "remediation_urgency": "Immediate" if priority_score >= 80 else "High" if priority_score >= 60 else "Medium",
                "fallback_prioritization": True
            })
        
        return sorted(prioritized, key=lambda x: x['priority_score'], reverse=True)

    def _display_prioritization_summary(self, findings: List[Dict]):
        """Display prioritization summary in rich format."""
        if not RICH_AVAILABLE or not findings:
            return
            
        critical = sum(1 for f in findings if f.get('severity') == 'Critical')
        high = sum(1 for f in findings if f.get('severity') == 'High')
        
        table = Table(title="📊 Vulnerability Prioritization Summary", show_header=True, header_style="bold red")
        table.add_column("Metric", style="cyan")
        table.add_column("Count", style="white")
        
        table.add_row("Total Findings", str(len(findings)))
        table.add_row("Critical Issues", str(critical))
        table.add_row("High Severity", str(high))
        table.add_row("Avg Priority Score", f"{sum(f.get('priority_score', 0) for f in findings) // len(findings)}")
        
        self.console.print(table)

    async def analyze_zero_day_pattern(self, code_pattern: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze code patterns for potential zero-day vulnerabilities using AI reasoning.
        
        Args:
            code_pattern: Code pattern to analyze
            context: Analysis context including file info, framework, etc.
            
        Returns:
            Zero-day analysis with confidence scores and recommendations
        """
        logger.info("🎯 Analyzing code pattern for zero-day potential")
        
        cache_key = self._generate_cache_key("zero_day_analysis", {
            "pattern_hash": hashlib.md5(code_pattern.encode()).hexdigest(),
            "context": context
        })
        
        # Check cache first
        cached_analysis = self._get_cached_response(cache_key)
        if cached_analysis:
            logger.info("📚 Using cached zero-day analysis")
            return cached_analysis
        
        try:
            prompt = self._build_zero_day_analysis_prompt(code_pattern, context)
            response_text = await self._call_ai_with_retry(prompt)
            
            analysis = self._parse_zero_day_response(response_text)
            
            # Cache the result
            self._cache_response(cache_key, analysis)
            
            logger.info(f"✅ Zero-day analysis completed - Risk: {analysis.get('risk_level', 'Unknown')}")
            return analysis
            
        except Exception as e:
            logger.error(f"Zero-day analysis failed: {str(e)}")
            return self._create_fallback_zero_day_analysis(code_pattern, context)

    def _build_zero_day_analysis_prompt(self, code_pattern: str, context: Dict[str, Any]) -> str:
        """Build prompt for zero-day vulnerability analysis"""
        
        framework_info = context.get('framework', 'generic')
        file_path = context.get('file_path', 'unknown')
        
        return f"""
        Analyze this code pattern for potential zero-day vulnerabilities:

        CODE PATTERN:
        ```php
        {code_pattern[:1000]}
        ```

        CONTEXT:
        - Framework: {framework_info}
        - File: {file_path}

        Return JSON with:
        - is_potential_zero_day: true/false
        - confidence_score: 0.0-1.0
        - risk_level: Critical/High/Medium/Low
        - vulnerability_type: Description
        - attack_vectors: List of potential attack vectors
        - suggested_fixes: List of remediation steps

        Return only valid JSON.
        """

    def _parse_zero_day_response(self, response_text: str) -> Dict[str, Any]:
        """Parse AI response for zero-day analysis"""
        try:
            json_str = self._extract_json_from_text(response_text)
            analysis = json.loads(json_str)
            
            # Validate required fields
            required_fields = ["is_potential_zero_day", "confidence_score", "risk_level"]
            for field in required_fields:
                if field not in analysis:
                    analysis[field] = self._get_default_zero_day_value(field)
            
            return analysis
            
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"Failed to parse zero-day analysis response: {str(e)}")
            return self._create_fallback_zero_day_analysis("", {})

    def _create_fallback_zero_day_analysis(self, code_pattern: str, context: Dict) -> Dict[str, Any]:
        """Create fallback zero-day analysis when AI fails"""
        return {
            "is_potential_zero_day": False,
            "confidence_score": 0.3,
            "risk_level": "Low",
            "vulnerability_type": "Analysis unavailable - AI backend failed",
            "attack_vectors": ["Manual analysis required"],
            "suggested_fixes": ["Conduct manual security review"],
            "fallback_analysis": True
        }

    def _get_default_zero_day_value(self, field: str) -> Any:
        """Get default values for zero-day analysis fields"""
        defaults = {
            "is_potential_zero_day": False,
            "confidence_score": 0.5,
            "risk_level": "Medium",
            "vulnerability_type": "Unknown",
            "attack_vectors": [],
            "suggested_fixes": []
        }
        return defaults.get(field, "Unknown")

    def get_backend_status(self) -> Dict[str, Any]:
        """Get detailed backend status information"""
        return {
            "active_backend": self.active_backend,
            "active_backend_info": self.get_active_backend_info(),
            "available_backends": {
                "gemma": self.gemma_available,
                "gemini": self.gemini_available,
                "ollama": self.ollama_available
            },
            "config": {
                "selected_backend": self.selected_backend,
                "temperature": self.config.get('temperature'),
                "max_tokens": self.config.get('max_tokens')
            }
        }

# Utility function for quick strategy generation
def create_quick_strategy(repo_url: str, api_key: str = None) -> Dict:
    """Generate quick analysis strategy with default settings."""
    engine = ReasoningEngine(api_key=api_key)
    return asyncio.run(engine.analyze_repository_strategy(repo_url=repo_url))

if __name__ == "__main__":
    # Test the reasoning engine
    print("🧪 Testing Reasoning Engine with Gemma 3 27B...")
    
    # Initialize with auto-detection
    engine = ReasoningEngine()
    
    # Test strategy generation
    try:
        strategy = asyncio.run(engine.analyze_repository_strategy(
            repo_url="https://github.com/example/php-app",
            language="php",
            framework="laravel",
            focus=["sqli", "xss"]
        ))
        
        print("✅ Strategy generated successfully!")
        print(f"Backend used: {engine.get_active_backend_info()}")
        print(json.dumps(strategy, indent=2))
        
    except Exception as e:
        print(f"❌ Test failed: {e}")