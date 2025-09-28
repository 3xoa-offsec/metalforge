# metalforge-ai/core/orchestrator.py
# Master Workflow Controller for METALFORGE AI
# Enhanced with Zero-Day Detection, AI Failure Analysis, and Advanced Security Research Capabilities

import logging
import os
import json
import time
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path
from dataclasses import dataclass

# Safe config import with fallback
try:
    from metalforge.config import get_config as get_metalforge_config
    def get_safe_config():
        return get_metalforge_config()
except ImportError:
    # Fallback configuration
    def get_safe_config():
        return type('Config', (), {
            'get': lambda self, key, default=None: {
                'enable_learning': True,
                'learning_rate': 0.01,
                'continuous_improvement': True,
                'pattern_recognition': True,
                'adaptive_thresholds': True,
                'ai_backend': 'gemini',
                'max_files': 1000,
                'confidence_threshold': 70
            }.get(key, default)
        })()

# Import with fallbacks for missing modules
try:
    from metalforge.targets.github_cloner import IntelligentRepositoryManager
    from metalforge.targets.file_discoverer import AdvancedCodebaseMapper
    from metalforge.core.code_analyzer import PHPMultiLayerAnalyzer
    from metalforge.core.exploit_generator import AdaptiveExploitGenerator
    from metalforge.core.reasoning_engine import ReasoningEngine
    from metalforge.core.zero_day_detector import ZeroDayDetectionEngine
    from metalforge.core.learning_engine import ContinuousLearningEngine
    
    # Advanced detection modules
    from metalforge.patterns.evolution_analyzer import CodePatternEvolutionAnalyzer
    from metalforge.detectors.dependency_analyzer import DependencyVulnerabilityPropagator
    from metalforge.detectors.architectural_analyzer import ArchitecturalAntiPatternDetector
    from metalforge.detectors.anomaly_detector import AdvancedAnomalyDetector
    from metalforge.detectors.logic_analyzer import LogicBombDetector
    from metalforge.correlation.historical_analyzer import HistoricalVulnerabilityCorrelator
    from metalforge.scoring.exploitability_scorer import ZeroDayExploitabilityScorer
    from metalforge.scoring.impact_assessor import ZeroDayImpactAssessor
    from metalforge.research.academic_integrator import AcademicResearchIntegrator
    from metalforge.forecasting.trend_predictor import VulnerabilityTrendPredictor
    
    ADVANCED_MODULES_AVAILABLE = True
except ImportError as e:
    logger = logging.getLogger(__name__)
    logger.warning(f"Some advanced modules not available: {e}")
    ADVANCED_MODULES_AVAILABLE = False
    # Create fallback classes
    class IntelligentRepositoryManager:
        def clone_and_prepare(self, repo_url, branch=None, config=None): 
            return "/tmp/repo"
    
    class AdvancedCodebaseMapper:
        def analyze_application_structure(self, repo_path): 
            return {"framework": "generic", "file_count": 0, "entry_points": []}
    
    class PHPMultiLayerAnalyzer:
        def analyze_entire_codebase_sync(self, repo_path, strategy): 
            return {"findings": [], "summary": {"total_findings": 0}}
    
    class AdaptiveExploitGenerator:
        def generate_context_aware_exploits(self, vuln, app_map): 
            return {"exploits": [], "status": "fallback"}
    
    class ReasoningEngine:
        def __init__(self, api_key=None, config=None): 
            self.api_key = api_key
            self.config = config or {}
        
        def analyze_repository_strategy(self, **kwargs):
            return {
                "approach": "comprehensive",
                "focus_areas": kwargs.get('focus', ['sqli', 'xss']),
                "techniques": ["static", "semantic", "contextual"],
                "complexity": "medium",
                "priorities": ["entry_points", "user_input_handling"],
                "tool_sequence": ["static_analysis", "semantic_analysis", "context_analysis"],
                "estimated_duration_minutes": 30
            }
        
        def prioritize_vulnerabilities(self, findings):
            return findings
    
    class ZeroDayDetectionEngine:
        def __init__(self, config): 
            self.config = config
        
        async def detect_zero_days(self, repo_path, context):
            return []
    
    class ContinuousLearningEngine:
        def __init__(self, learning_dir="learning", enable_online_learning=True): 
            pass
        
        async def learn_from_analysis(self, results, feedback=None): 
            return {}
    
    # Advanced detection fallbacks
    class CodePatternEvolutionAnalyzer:
        def track_pattern_evolution(self, repo_path, max_commits=100): 
            return []
    
    class DependencyVulnerabilityPropagator:
        def analyze_dependency_chain(self, repo_path): 
            return {}
    
    class ArchitecturalAntiPatternDetector:
        def detect_architectural_flaws(self, repo_path, app_map): 
            return []
    
    class AdvancedAnomalyDetector:
        def detect_deviations_from_norms(self, repo_path, baseline_repos=None): 
            return []
    
    class LogicBombDetector:
        def analyze_control_flow_vulnerabilities(self, repo_path): 
            return []
    
    class HistoricalVulnerabilityCorrelator:
        def correlate_with_past_vulnerabilities(self, findings, repo_context): 
            return []
    
    class ZeroDayExploitabilityScorer:
        def calculate_exploitability_score(self, vulnerability, context=None): 
            return type('Exploitability', (), {
                'attack_complexity': 'Medium',
                'privileges_required': 'None',
                'exploitability_score': 5.0,
                'weaponization_potential': 'Medium'
            })()
    
    class ZeroDayImpactAssessor:
        def assess_business_impact(self, vulnerability, project_info): 
            return type('Impact', (), {
                'impact_score': 5.0,
                'affected_users': 1000,
                'data_sensitivity': 'Medium',
                'financial_impact': 'Medium'
            })()
    
    class AcademicResearchIntegrator:
        def integrate_research_findings(self, research_sources=None): 
            return {}
    
    class VulnerabilityTrendPredictor:
        def predict_emerging_patterns(self, analysis_context=None): 
            return []

# Set up logging
logger = logging.getLogger(__name__)

@dataclass
class AnalysisConfig:
    """Configuration for analysis workflow"""
    repo_url: str
    framework: Optional[str] = "generic"
    focus: List[str] = None
    research_mode: bool = False
    zero_day_mode: bool = False
    max_files: int = 1000
    confidence_threshold: int = 70
    output_dir: str = "metalforge_outputs"
    
    def __post_init__(self):
        if self.focus is None:
            self.focus = ["sqli", "xss"]

@dataclass
class WorkflowMetrics:
    """Track performance metrics throughout the workflow"""
    start_time: float
    phase_durations: Dict[str, float] = None
    files_analyzed: int = 0
    vulnerabilities_found: int = 0
    exploits_generated: int = 0
    
    def __post_init__(self):
        if self.phase_durations is None:
            self.phase_durations = {}

try:
    from rich.console import Console
    from rich.progress import (
        Progress, 
        SpinnerColumn, 
        TextColumn,
        BarColumn,
        TaskProgressColumn,
        TimeRemainingColumn,
        MofNCompleteColumn
    )
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    # Create fallback classes
    class Console:
        def print(self, *args, **kwargs): pass
    class Progress:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def add_task(self, *args, **kwargs): return 0
        def update(self, *args, **kwargs): pass
        def advance(self, *args, **kwargs): pass
    class Panel:
        def __init__(self, *args, **kwargs): pass
        @classmethod
        def fit(cls, *args, **kwargs): return cls()

class AnalysisOrchestrator:
    """
    Enhanced master controller for METALFORGE AI with zero-day detection capabilities.
    Manages comprehensive security analysis including novel vulnerability identification.
    """
    
    def __init__(self, api_key: str = None, workspace_dir: str = "workspace",
                 enable_zero_day_detection: bool = False, enable_ai_reasoning: bool = True,
                 config: Dict[str, Any] = None, **kwargs):
        """
        Initialize the enhanced orchestrator with zero-day detection capabilities.
        
        Args:
            api_key: Gemini API key for AI reasoning
            workspace_dir: Directory for temporary files and analysis
            enable_zero_day_detection: Enable advanced zero-day vulnerability detection
            enable_ai_reasoning: Enable AI-powered failure analysis and reasoning
            config: Configuration dictionary (optional)
        """
        self.workspace_dir = Path(workspace_dir)
        self.workspace_dir.mkdir(exist_ok=True)
        
        self.console = Console() if RICH_AVAILABLE else Console()
        self.metrics = None
        self.enable_zero_day_detection = enable_zero_day_detection
        self.enable_ai_reasoning = enable_ai_reasoning
        
        # Get configuration - FIXED: Use dict-based config
        if config is None:
            self.config = {
                'enable_learning': True,
                'learning_rate': 0.01,
                'continuous_improvement': True,
                'pattern_recognition': True,
                'adaptive_thresholds': True,
                'ai_backend': 'gemini',
                'max_files': 1000,
                'confidence_threshold': 70,
                'enable_ai_assistance': enable_ai_reasoning
            }
        else:
            self.config = config
        
        # Initialize components with proper error handling
        try:
            self.cloner = IntelligentRepositoryManager(workspace_dir=str(self.workspace_dir))
        except Exception as e:
            logger.warning(f"Failed to initialize cloner: {e}")
            self.cloner = IntelligentRepositoryManager()
        
        self.mapper = AdvancedCodebaseMapper()
        
        # Initialize AI components with proper error handling - FIXED
        self.reasoning = None
        if enable_ai_reasoning:
            try:
                # Create proper config for reasoning engine
                reasoning_config = {
                    'ai_backend': self.config.get('ai_backend', 'gemini'),
                    'enable_learning': self.config.get('enable_learning', True),
                    'max_tokens': 2048,
                    'temperature': 0.7
                }
                self.reasoning = ReasoningEngine(api_key=api_key, config=reasoning_config)
                logger.info("✅ ReasoningEngine initialized successfully")
            except Exception as e:
                logger.warning(f"Failed to initialize ReasoningEngine: {e}")
                # Create a simple fallback
                self.reasoning = ReasoningEngine(api_key=api_key, config={})
        
        # Initialize analyzer
        try:
            self.analyzer = PHPMultiLayerAnalyzer()
        except Exception as e:
            logger.error(f"Failed to initialize analyzer: {e}")
            raise
        
        # Initialize exploit generator
        try:
            self.exploit_generator = AdaptiveExploitGenerator(gemini_api_key=api_key)
        except Exception as e:
            logger.warning(f"Failed to initialize exploit generator: {e}")
            self.exploit_generator = AdaptiveExploitGenerator()
        
        # Initialize zero-day detection engine if enabled
        self.zero_day_detector = None
        if enable_zero_day_detection:
            try:
                zero_day_config = {
                    'api_key': api_key,
                    'enable_ai_reasoning': enable_ai_reasoning,
                    'confidence_threshold': self.config.get('confidence_threshold', 70)
                }
                self.zero_day_detector = ZeroDayDetectionEngine(zero_day_config)
                logger.info("✅ Zero-day detection engine initialized")
            except Exception as e:
                logger.warning(f"Zero-day detection engine initialization failed: {e}")
                self.enable_zero_day_detection = False
        
        # Initialize continuous learning engine
        self.learning_engine = None
        try:
            self.learning_engine = ContinuousLearningEngine(
                learning_dir=str(self.workspace_dir / "learning"),
                enable_online_learning=self.config.get('enable_learning', True)
            )
            logger.info("✅ Continuous learning engine initialized")
        except Exception as e:
            logger.warning(f"Learning engine initialization failed: {e}")
        
        # Initialize advanced analyzers with error handling
        self.advanced_analyzers_available = False
        if ADVANCED_MODULES_AVAILABLE:
            try:
                self.pattern_evolution_analyzer = CodePatternEvolutionAnalyzer()
                self.dependency_analyzer = DependencyVulnerabilityPropagator()
                self.architectural_analyzer = ArchitecturalAntiPatternDetector()
                self.anomaly_detector = AdvancedAnomalyDetector()
                self.logic_analyzer = LogicBombDetector()
                self.historical_correlator = HistoricalVulnerabilityCorrelator()
                self.exploitability_scorer = ZeroDayExploitabilityScorer()
                self.impact_assessor = ZeroDayImpactAssessor()
                self.research_integrator = AcademicResearchIntegrator()
                self.trend_predictor = VulnerabilityTrendPredictor()
                self.advanced_analyzers_available = True
                logger.info("✅ Advanced analyzers initialized")
            except Exception as e:
                logger.warning(f"Failed to initialize some advanced analyzers: {e}")
                self._initialize_fallback_analyzers()
        else:
            self._initialize_fallback_analyzers()
        
        logger.info(f"Orchestrator initialized with workspace: {self.workspace_dir}")
        logger.info(f"Zero-day detection: {'Enabled' if self.enable_zero_day_detection else 'Disabled'}")
        logger.info(f"AI reasoning: {'Enabled' if self.enable_ai_reasoning else 'Disabled'}")
        logger.info(f"Advanced analyzers: {'Enabled' if self.advanced_analyzers_available else 'Disabled'}")

    def _initialize_fallback_analyzers(self):
        """Initialize fallback analyzer instances"""
        self.pattern_evolution_analyzer = CodePatternEvolutionAnalyzer()
        self.dependency_analyzer = DependencyVulnerabilityPropagator()
        self.architectural_analyzer = ArchitecturalAntiPatternDetector()
        self.anomaly_detector = AdvancedAnomalyDetector()
        self.logic_analyzer = LogicBombDetector()
        self.historical_correlator = HistoricalVulnerabilityCorrelator()
        self.exploitability_scorer = ZeroDayExploitabilityScorer()
        self.impact_assessor = ZeroDayImpactAssessor()
        self.research_integrator = AcademicResearchIntegrator()
        self.trend_predictor = VulnerabilityTrendPredictor()

    async def execute_full_workflow(
        self,
        repo_url: str,
        framework: Optional[str] = None,
        focus: Optional[List[str]] = None,
        research_mode: bool = False,
        zero_day_mode: bool = False,
        max_files: int = 1000,
        confidence_threshold: int = 70
    ) -> Dict[str, Any]:
        """
        Execute the complete METALFORGE AI analysis workflow with zero-day detection.
        
        Args:
            repo_url: GitHub repository URL to analyze
            framework: Specific PHP framework to optimize analysis for
            focus: List of vulnerability types to prioritize
            research_mode: Enable detailed analysis for research purposes
            zero_day_mode: Enable zero-day vulnerability detection
            max_files: Maximum number of files to analyze
            confidence_threshold: Minimum confidence threshold for findings
            
        Returns:
            Dictionary containing comprehensive analysis results including zero-day findings
        """
        # Initialize configuration and metrics
        config = AnalysisConfig(
            repo_url=repo_url,
            framework=framework,
            focus=focus or ["sqli", "xss"],
            research_mode=research_mode,
            zero_day_mode=zero_day_mode,
            max_files=max_files,
            confidence_threshold=confidence_threshold
        )
        
        self.metrics = WorkflowMetrics(start_time=time.time())
        
        self._display_enhanced_workflow_header(config)
        
        try:
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TaskProgressColumn(),
                    TimeRemainingColumn(),
                    MofNCompleteColumn(),
                    console=self.console,
                    expand=True
                ) as progress:
                    
                    # Phase 1: Intelligence Gathering
                    phase1_task = progress.add_task("[bold blue]Phase 1: Intelligence Gathering...", total=3)
                    repo_path, app_map, strategy = await self._execute_phase_1(config, progress, phase1_task)
                    
                    # Phase 2: Multi-Layer Analysis
                    phase2_task = progress.add_task("[bold green]Phase 2: Multi-Layer Analysis...", total=4)
                    findings = await self._execute_phase_2(config, repo_path, strategy, progress, phase2_task)
                    
                    # Phase 3: Exploit Development
                    phase3_task = progress.add_task("[bold red]Phase 3: Exploit Development...", total=2)
                    exploits = await self._execute_phase_3(config, findings, app_map, progress, phase3_task)
                    
                    # Phase 4: Reporting & Synthesis
                    phase4_task = progress.add_task("[bold magenta]Phase 4: Reporting & Synthesis...", total=3)
                    report = await self._execute_phase_4(config, findings, exploits, progress, phase4_task)
                    
                    # Phase 5: Zero-Day Detection (if enabled)
                    zero_day_findings = []
                    if self.enable_zero_day_detection and zero_day_mode:
                        phase5_task = progress.add_task("[bold red]Phase 5: Zero-day detection...", total=2)
                        zero_day_findings = await self._execute_zero_day_detection(config, repo_path, progress, phase5_task)
                    
                    # Phase 6: Continuous Learning (if enabled)
                    learning_results = {}
                    if self.learning_engine:
                        phase6_task = progress.add_task("[bold purple]Phase 6: Continuous learning...", total=2)
                        learning_results = await self._execute_continuous_learning(
                            {"findings": findings, "exploits": exploits, "zero_day_findings": zero_day_findings},
                            progress, phase6_task
                        )
                    
                    # Phase 7: Advanced Analysis (Pattern Evolution, Dependencies, etc.)
                    advanced_analysis = {}
                    if self.advanced_analyzers_available:
                        phase7_task = progress.add_task("[bold cyan]Phase 7: Advanced analysis...", total=6)
                        advanced_analysis = await self._execute_advanced_analysis(config, repo_path, app_map, findings, progress, phase7_task)
                    
                    self.metrics.phase_durations["total"] = time.time() - self.metrics.start_time
                    
                    result = await self._compile_final_results(config, report, exploits, zero_day_findings, learning_results, advanced_analysis)
                    
                    self._display_enhanced_workflow_summary(result)
                    return result
            else:
                # Fallback without rich progress
                return await self._execute_workflow_simple(config)
                
        except Exception as e:
            # Enhanced error handling with AI reasoning
            await self._handle_workflow_error_with_ai(e, config)
            raise

    async def _execute_workflow_simple(self, config: AnalysisConfig) -> Dict[str, Any]:
        """Execute workflow without rich progress for fallback"""
        logger.info("Starting simple workflow execution...")
        
        try:
            # Phase 1: Intelligence Gathering
            repo_path, app_map, strategy = await self._execute_phase_1_simple(config)
            
            # Phase 2: Multi-Layer Analysis
            findings = await self._execute_phase_2_simple(config, repo_path, strategy)
            
            # Phase 3: Exploit Development
            exploits = await self._execute_phase_3_simple(config, findings, app_map)
            
            # Phase 4: Reporting
            report = await self._execute_phase_4_simple(config, findings, exploits)
            
            # Compile results
            result = {
                "report": report,
                "exploits": exploits,
                "zero_day_findings": [],
                "learning_results": {},
                "advanced_analysis": {},
                "metrics": self._compile_metrics(),
                "config": config.__dict__
            }
            
            logger.info("Workflow completed successfully")
            return result
            
        except Exception as e:
            logger.error(f"Simple workflow failed: {e}")
            raise

    async def _execute_phase_1(self, config: AnalysisConfig, progress: Progress, task_id: int) -> Tuple[str, Dict, Dict]:
        """Execute Phase 1: Intelligence Gathering"""
        phase_start = time.time()
        
        try:
            # Step 1.1: Repository Acquisition
            progress.update(task_id, description="[cyan]Cloning repository...")
            repo_path = self._acquire_repository(config.repo_url)
            progress.advance(task_id)
            
            # Step 1.2: Codebase Mapping
            progress.update(task_id, description="[cyan]Mapping codebase structure...")
            app_map = self._map_codebase(repo_path)
            progress.advance(task_id)
            
            # Step 1.3: Strategic Planning
            progress.update(task_id, description="[cyan]Planning analysis strategy...")
            strategy = self._plan_analysis(config, app_map)
            progress.advance(task_id)
            
            self.metrics.phase_durations["phase_1"] = time.time() - phase_start
            return repo_path, app_map, strategy
            
        except Exception as e:
            logger.error(f"Phase 1 failed: {str(e)}")
            raise RuntimeError(f"Intelligence gathering failed: {str(e)}")

    async def _execute_phase_1_simple(self, config: AnalysisConfig) -> Tuple[str, Dict, Dict]:
        """Simple Phase 1 without rich progress"""
        logger.info("Phase 1: Intelligence Gathering...")
        
        repo_path = self._acquire_repository(config.repo_url)
        app_map = self._map_codebase(repo_path)
        strategy = self._plan_analysis(config, app_map)
        
        return repo_path, app_map, strategy

    async def _execute_phase_2(self, config: AnalysisConfig, repo_path: str, strategy: Dict, 
                               progress: Progress, task_id: int) -> Dict[str, Any]:
        """Execute Phase 2: Multi-Layer Analysis"""
        phase_start = time.time()
        
        try:
            # Use synchronous analysis for reliability
            progress.update(task_id, description="[green]Running multi-layer analysis...")
            analysis_results = self.analyzer.analyze_entire_codebase_sync(str(repo_path), strategy)
            progress.advance(task_id)
            
            # Extract findings from results
            findings = []
            if isinstance(analysis_results, dict):
                if 'findings' in analysis_results:
                    findings = analysis_results['findings']
                elif 'static' in analysis_results:
                    # Combine all layers
                    findings = (
                        analysis_results.get('static', []) + 
                        analysis_results.get('semantic', []) + 
                        analysis_results.get('context', [])
                    )
                elif 'summary' in analysis_results:
                    findings = analysis_results.get('findings', [])
            
            self.metrics.phase_durations["phase_2"] = time.time() - phase_start
            self.metrics.vulnerabilities_found = len(findings)
            
            return findings
            
        except Exception as e:
            logger.error(f"Phase 2 failed: {str(e)}")
            progress.advance(task_id)  # Ensure progress continues
            return []  # Return empty findings instead of crashing

    async def _execute_phase_2_simple(self, config: AnalysisConfig, repo_path: str, strategy: Dict) -> Dict[str, Any]:
        """Simple Phase 2 without rich progress"""
        logger.info("Phase 2: Multi-Layer Analysis...")
        
        try:
            analysis_results = self.analyzer.analyze_entire_codebase_sync(str(repo_path), strategy)
            findings = analysis_results.get('findings', [])
            return findings
        except Exception as e:
            logger.error(f"Analysis failed: {e}")
            return []

    async def _execute_phase_3(self, config: AnalysisConfig, findings: List[Dict], 
                        app_map: Dict, progress: Progress, task_id: int) -> List[Dict]:
        """Execute Phase 3: Exploit Development"""
        phase_start = time.time()
        
        try:
            # Step 3.1: Prioritize Findings
            progress.update(task_id, description="[red]Prioritizing vulnerabilities...")
            prioritized_findings = self._prioritize_findings(findings, config.research_mode)
            progress.advance(task_id)
            
            # Step 3.2: Generate Exploits
            progress.update(task_id, description="[red]Generating exploits...")
            exploits = self._generate_exploits(prioritized_findings, app_map)
            progress.advance(task_id)
            
            self.metrics.phase_durations["phase_3"] = time.time() - phase_start
            self.metrics.exploits_generated = len(exploits)
            
            return exploits
            
        except Exception as e:
            logger.error(f"Phase 3 failed: {str(e)}")
            progress.advance(task_id)
            return []  # Return empty exploits

    async def _execute_phase_3_simple(self, config: AnalysisConfig, findings: List[Dict], 
                        app_map: Dict) -> List[Dict]:
        """Simple Phase 3 without rich progress"""
        logger.info("Phase 3: Exploit Development...")
        
        prioritized_findings = self._prioritize_findings(findings, config.research_mode)
        exploits = self._generate_exploits(prioritized_findings, app_map)
        
        return exploits

    async def _execute_phase_4(self, config: AnalysisConfig, findings: List[Dict], 
                        exploits: List[Dict], progress: Progress, task_id: int) -> Dict[str, Any]:
        """Execute Phase 4: Reporting & Synthesis"""
        phase_start = time.time()
        
        try:
            # Step 4.1: Generate Comprehensive Report
            progress.update(task_id, description="[magenta]Generating report...")
            report = self._synthesize_comprehensive_report(config, findings, exploits)
            progress.advance(task_id)
            
            # Step 4.2: Save Output Files
            progress.update(task_id, description="[magenta]Saving outputs...")
            self._save_analysis_outputs(config, report, exploits)
            progress.advance(task_id)
            
            # Step 4.3: Generate Executive Summary
            progress.update(task_id, description="[magenta]Creating summary...")
            executive_summary = self._generate_executive_summary(report)
            progress.advance(task_id)
            
            self.metrics.phase_durations["phase_4"] = time.time() - phase_start
            
            return report
            
        except Exception as e:
            logger.error(f"Phase 4 failed: {str(e)}")
            progress.advance(task_id)
            return self._create_fallback_report(config, findings, exploits)

    async def _execute_phase_4_simple(self, config: AnalysisConfig, findings: List[Dict], 
                        exploits: List[Dict]) -> Dict[str, Any]:
        """Simple Phase 4 without rich progress"""
        logger.info("Phase 4: Reporting & Synthesis...")
        
        report = self._synthesize_comprehensive_report(config, findings, exploits)
        self._save_analysis_outputs(config, report, exploits)
        
        return report

    async def _execute_zero_day_detection(self, config: AnalysisConfig, repo_path: str, 
                                  progress: Progress, task_id: int) -> List[Dict]:
        """Execute zero-day vulnerability detection phase"""
        if not self.zero_day_detector:
            progress.advance(task_id)
            progress.advance(task_id)
            return []
        
        try:
            progress.update(task_id, description="[red]Analyzing for zero-day patterns...")
            
            # Prepare analysis context
            analysis_context = {
                "framework": config.framework,
                "focus_areas": config.focus,
                "confidence_threshold": config.confidence_threshold,
                "max_files": config.max_files
            }
            
            # Run zero-day detection (async)
            zero_day_candidates = await self.zero_day_detector.detect_zero_days(repo_path, analysis_context)
            
            progress.advance(task_id)
            
            progress.update(task_id, description="[red]Processing zero-day findings...")
            
            # Convert to serializable format
            zero_day_findings = []
            for candidate in zero_day_candidates:
                if hasattr(candidate, '__dict__'):
                    finding = candidate.__dict__
                else:
                    finding = dict(candidate) if hasattr(candidate, 'items') else {}
                
                zero_day_findings.append({
                    "id": finding.get('vulnerability_id', 'unknown'),
                    "type": finding.get('vulnerability_type', 'Unknown'),
                    "confidence": finding.get('confidence_score', 0),
                    "severity": finding.get('severity_prediction', 'Medium'),
                    "file_path": finding.get('file_path', 'unknown'),
                    "line_number": finding.get('line_number', 0),
                    "code_snippet": finding.get('affected_code', ''),
                    "analysis_method": "zero_day_detection"
                })
            
            progress.advance(task_id)
            
            logger.info(f"Zero-day detection completed: {len(zero_day_findings)} candidates found")
            return zero_day_findings
            
        except Exception as e:
            logger.error(f"Zero-day detection failed: {str(e)}")
            progress.advance(task_id)
            progress.advance(task_id)
            return []

    async def _execute_continuous_learning(self, analysis_results: Dict, progress: Progress, task_id: int) -> Dict[str, Any]:
        """Execute continuous learning phase"""
        if not self.learning_engine:
            progress.advance(task_id)
            progress.advance(task_id)
            return {}
        
        try:
            progress.update(task_id, description="[purple]Learning from analysis results...")
            
            # Learn from current analysis
            learning_results = await self.learning_engine.learn_from_analysis(
                analysis_results, 
                feedback=None
            )
            
            progress.advance(task_id)
            
            progress.update(task_id, description="[purple]Updating detection models...")
            
            # Update models if significant learning occurred
            if learning_results.get("learning_examples", 0) > 5:
                model_updates = await self.learning_engine.adapt_to_new_patterns(
                    analysis_results.get("findings", [])
                )
                learning_results["model_updates"] = model_updates
            
            progress.advance(task_id)
            
            logger.info(f"Continuous learning completed: {learning_results.get('learning_examples', 0)} examples processed")
            return learning_results
            
        except Exception as e:
            logger.error(f"Continuous learning failed: {str(e)}")
            progress.advance(task_id)
            progress.advance(task_id)
            return {"error": str(e), "learning_status": "failed"}

    async def _execute_advanced_analysis(self, config: AnalysisConfig, repo_path: str, app_map: Dict,
                                 findings: List[Dict], progress: Progress, task_id: int) -> Dict[str, Any]:
        """Execute advanced analysis including pattern evolution, dependencies, etc."""
        try:
            advanced_results = {}
            
            # 1. Pattern Evolution Analysis
            progress.update(task_id, description="[cyan]Analyzing pattern evolution...")
            pattern_evolutions = self.pattern_evolution_analyzer.track_pattern_evolution(repo_path)
            advanced_results['pattern_evolutions'] = [
                {
                    'pattern_id': getattr(pe, 'pattern_id', 'unknown'),
                    'evolution_type': getattr(pe, 'evolution_type', 'unknown'),
                    'risk_score': getattr(pe, 'risk_score', 0),
                    'file_path': getattr(pe, 'file_path', 'unknown')
                } for pe in pattern_evolutions
            ]
            progress.advance(task_id)
            
            # 2. Dependency Chain Analysis
            progress.update(task_id, description="[cyan]Analyzing dependency vulnerabilities...")
            dependency_analysis = self.dependency_analyzer.analyze_dependency_chain(repo_path)
            advanced_results['dependency_vulnerabilities'] = dependency_analysis
            progress.advance(task_id)
            
            # 3. Architectural Anti-Pattern Detection
            progress.update(task_id, description="[cyan]Detecting architectural flaws...")
            architectural_flaws = self.architectural_analyzer.detect_architectural_flaws(repo_path, app_map)
            advanced_results['architectural_flaws'] = [
                {
                    'flaw_id': getattr(af, 'flaw_id', 'unknown'),
                    'flaw_type': getattr(af, 'flaw_type', 'unknown'),
                    'severity': getattr(af, 'severity', 'Medium'),
                    'description': getattr(af, 'description', '')
                } for af in architectural_flaws
            ]
            progress.advance(task_id)
            
            # 4. Code Anomaly Detection
            progress.update(task_id, description="[cyan]Detecting code anomalies...")
            code_anomalies = self.anomaly_detector.detect_deviations_from_norms(repo_path)
            advanced_results['code_anomalies'] = [
                {
                    'anomaly_id': getattr(ca, 'anomaly_id', 'unknown'),
                    'file_path': getattr(ca, 'file_path', 'unknown'),
                    'anomaly_type': getattr(ca, 'anomaly_type', 'unknown'),
                    'anomaly_score': getattr(ca, 'anomaly_score', 0)
                } for ca in code_anomalies
            ]
            progress.advance(task_id)
            
            # 5. Logic Vulnerability Analysis
            progress.update(task_id, description="[cyan]Analyzing logic vulnerabilities...")
            logic_vulnerabilities = self.logic_analyzer.analyze_control_flow_vulnerabilities(repo_path)
            advanced_results['logic_vulnerabilities'] = [
                {
                    'logic_id': getattr(lv, 'logic_id', 'unknown'),
                    'vulnerability_type': getattr(lv, 'vulnerability_type', 'unknown'),
                    'file_path': getattr(lv, 'file_path', 'unknown')
                } for lv in logic_vulnerabilities
            ]
            progress.advance(task_id)
            
            # 6. Historical Correlation
            progress.update(task_id, description="[cyan]Correlating with historical data...")
            historical_correlations = self.historical_correlator.correlate_with_past_vulnerabilities(findings, {'framework': config.framework})
            advanced_results['historical_correlations'] = historical_correlations
            progress.advance(task_id)
            
            return advanced_results
            
        except Exception as e:
            logger.error(f"Advanced analysis failed: {e}")
            progress.advance(task_id, advance=6)  # Skip remaining tasks
            return {}

    async def _compile_final_results(self, config: AnalysisConfig, report: Dict, exploits: List[Dict],
                                   zero_day_findings: List[Dict], learning_results: Dict, 
                                   advanced_analysis: Dict) -> Dict[str, Any]:
        """Compile final results from all phases"""
        
        result = {
            "report": report,
            "exploits": exploits,
            "zero_day_findings": zero_day_findings,
            "learning_results": learning_results,
            "advanced_analysis": advanced_analysis,
            "metrics": self._compile_metrics(),
            "config": config.__dict__,
            "enhanced_features": {
                "zero_day_detection": self.enable_zero_day_detection and config.zero_day_mode,
                "ai_reasoning": self.enable_ai_reasoning,
                "zero_day_count": len(zero_day_findings),
                "continuous_learning": self.learning_engine is not None,
                "learning_examples": learning_results.get("learning_examples", 0),
                "advanced_analysis_enabled": self.advanced_analyzers_available,
            }
        }
        
        # Add advanced analysis counts if available
        if advanced_analysis:
            result["enhanced_features"].update({
                "pattern_evolution_analysis": len(advanced_analysis.get("pattern_evolutions", [])),
                "architectural_flaws": len(advanced_analysis.get("architectural_flaws", [])),
                "dependency_risks": len(advanced_analysis.get("dependency_vulnerabilities", [])),
                "anomaly_detections": len(advanced_analysis.get("code_anomalies", [])),
                "logic_vulnerabilities": len(advanced_analysis.get("logic_vulnerabilities", []))
            })
        
        return result

    # ... (rest of the methods remain largely the same but with added error handling)

    def _acquire_repository(self, repo_url: str) -> str:
        """Clone and prepare repository for analysis"""
        logger.info(f"Acquiring repository: {repo_url}")
        
        try:
            repo_path = self.cloner.clone_and_prepare(repo_url)
            
            if not Path(repo_path).exists():
                raise ValueError(f"Repository path does not exist: {repo_path}")
                
            logger.info(f"Repository acquired: {repo_path}")
            return repo_path
            
        except Exception as e:
            logger.error(f"Repository acquisition failed: {str(e)}")
            raise RuntimeError(f"Failed to clone repository: {str(e)}")

    def _map_codebase(self, repo_path: str) -> Dict[str, Any]:
        """Analyze codebase structure and framework detection"""
        logger.info("Mapping codebase structure")
        
        try:
            app_map = self.mapper.analyze_application_structure(repo_path)
            
            # Enhance with basic file discovery if not provided
            if "files" not in app_map:
                import os
                php_files = []
                for root, dirs, files in os.walk(repo_path):
                    for file in files:
                        if file.endswith('.php'):
                            php_files.append(os.path.join(root, file))
                app_map["files"] = php_files
                app_map["file_count"] = len(php_files)
                
            logger.info(f"Codebase mapped: {app_map.get('file_count', 0)} files")
            return app_map
            
        except Exception as e:
            logger.error(f"Codebase mapping failed: {str(e)}")
            # Return basic app map
            return {"framework": "generic", "file_count": 0, "entry_points": []}

    def _plan_analysis(self, config: AnalysisConfig, app_map: Dict) -> Dict[str, Any]:
        """Generate analysis strategy using AI reasoning"""
        logger.info("Planning analysis strategy")
        
        try:
            if self.reasoning:
                strategy = self.reasoning.analyze_repository_strategy(
                    repo_url=config.repo_url,
                    language="php",
                    framework=config.framework,
                    focus=config.focus,
                    research_mode=config.research_mode,
                    app_map=app_map
                )
            else:
                strategy = {
                    "approach": "comprehensive",
                    "focus_areas": config.focus,
                    "techniques": ["static", "semantic", "contextual"],
                    "complexity": "medium",
                    "priorities": ["entry_points", "user_input_handling"],
                    "tool_sequence": ["static_analysis", "semantic_analysis", "context_analysis"],
                    "estimated_duration_minutes": 30
                }
            
            logger.info(f"Analysis strategy created: {strategy.get('approach', 'standard')}")
            return strategy
            
        except Exception as e:
            logger.error(f"Strategy planning failed: {str(e)}")
            # Fallback strategy
            return {
                "approach": "comprehensive",
                "focus_areas": config.focus,
                "techniques": ["static", "semantic", "contextual"],
                "complexity": "medium",
                "priorities": ["entry_points", "user_input_handling"],
                "estimated_duration_minutes": 30
            }

    def _prioritize_findings(self, findings: List[Dict], research_mode: bool) -> List[Dict]:
        """Prioritize findings based on severity and context"""
        logger.info("Prioritizing findings")
        
        try:
            if self.reasoning:
                prioritized = self.reasoning.prioritize_vulnerabilities(findings)
            else:
                prioritized = findings
            
            # Sort by severity and confidence
            severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
            prioritized.sort(key=lambda x: (
                severity_order.get(x.get('severity', 'Low'), 0),
                x.get('confidence', 0)
            ), reverse=True)
            
            logger.info(f"Prioritized {len(prioritized)} findings")
            return prioritized
            
        except Exception as e:
            logger.error(f"Prioritization failed: {str(e)}")
            # Fallback prioritization
            return sorted(findings, key=lambda x: x.get('severity', 'Low'), reverse=True)

    def _generate_exploits(self, findings: List[Dict], app_map: Dict) -> List[Dict]:
        """Generate context-aware exploits for findings"""
        logger.info("Generating exploits")
        
        try:
            exploits = []
            for i, finding in enumerate(findings[:5]):  # Limit to top 5 for performance
                exploit = self.exploit_generator.generate_context_aware_exploits(finding, app_map)
                if exploit:
                    exploit['finding_id'] = i
                    exploits.append(exploit)
                
            logger.info(f"Generated {len(exploits)} exploits")
            return exploits
            
        except Exception as e:
            logger.error(f"Exploit generation failed: {str(e)}")
            return []

    def _synthesize_comprehensive_report(self, config: AnalysisConfig, findings: List[Dict], exploits: List[Dict]) -> Dict[str, Any]:
        """Generate comprehensive vulnerability report"""
        logger.info("Synthesizing comprehensive report")
        
        critical_count = sum(1 for f in findings if f.get('severity') == 'Critical')
        high_count = sum(1 for f in findings if f.get('severity') == 'High')
        
        return {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "repository": config.repo_url,
                "framework": config.framework,
                "research_mode": config.research_mode,
                "analysis_duration": self.metrics.phase_durations.get("total", 0)
            },
            "summary": {
                "total_vulnerabilities": len(findings),
                "critical_vulnerabilities": critical_count,
                "high_vulnerabilities": high_count,
                "exploits_generated": len(exploits),
                "risk_level": "Critical" if critical_count > 0 else "High" if high_count > 0 else "Medium"
            },
            "vulnerabilities": findings,
            "exploits": exploits,
            "recommendations": self._generate_remediation_recommendations(findings),
        }

    def _create_fallback_report(self, config: AnalysisConfig, findings: List[Dict], exploits: List[Dict]) -> Dict[str, Any]:
        """Create fallback report when main reporting fails"""
        return {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "repository": config.repo_url,
                "framework": config.framework,
                "research_mode": config.research_mode,
                "analysis_duration": 0,
                "fallback_report": True
            },
            "summary": {
                "total_vulnerabilities": len(findings),
                "critical_vulnerabilities": 0,
                "high_vulnerabilities": 0,
                "exploits_generated": len(exploits),
                "risk_level": "Unknown"
            },
            "vulnerabilities": findings,
            "exploits": exploits,
            "recommendations": []
        }

    def _generate_remediation_recommendations(self, findings: List[Dict]) -> List[Dict]:
        """Generate specific remediation recommendations"""
        recommendations = []
        vuln_types = set(f.get('type') for f in findings)
        
        recommendation_templates = {
            'sql_injection': 'Use prepared statements and parameterized queries',
            'xss': 'Implement output encoding and content security policies',
            'command_injection': 'Validate and sanitize all user inputs, use safe execution functions',
            'file_inclusion': 'Validate file paths and use allowlists',
            'rce': 'Avoid using eval() and similar functions with user input'
        }
        
        for vuln_type in vuln_types:
            if vuln_type in recommendation_templates:
                recommendations.append({
                    'vulnerability_type': vuln_type,
                    'recommendation': recommendation_templates[vuln_type],
                    'priority': 'Critical' if vuln_type in ['sql_injection', 'command_injection', 'rce'] else 'High'
                })
                
        return recommendations

    def _save_analysis_outputs(self, config: AnalysisConfig, report: Dict, exploits: List[Dict]):
        """Save all analysis outputs to files"""
        output_dir = Path(config.output_dir)
        output_dir.mkdir(exist_ok=True)
        
        # Save main report
        report_path = output_dir / "vulnerability_report.json"
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            
        # Save exploits
        if exploits:
            exploits_dir = output_dir / "exploits"
            exploits_dir.mkdir(exist_ok=True)
            
            for i, exploit in enumerate(exploits):
                exploit_path = exploits_dir / f"exploit_{i:03d}.json"
                with open(exploit_path, 'w', encoding='utf-8') as f:
                    json.dump(exploit, f, indent=2, ensure_ascii=False)

    def _generate_executive_summary(self, report: Dict) -> str:
        """Generate executive summary markdown"""
        summary = f"""# METALFORGE AI Security Analysis Report
        
## Executive Summary
        
- **Repository Analyzed**: {report['metadata']['repository']}
- **Analysis Date**: {report['metadata']['generated_at']}
- **Total Vulnerabilities**: {report['summary']['total_vulnerabilities']}
- **Critical Issues**: {report['summary']['critical_vulnerabilities']}
- **Overall Risk Level**: {report['summary']['risk_level']}

## Key Findings

This automated security analysis identified {report['summary']['total_vulnerabilities']} 
potential security vulnerabilities, including {report['summary']['critical_vulnerabilities']} 
critical issues that require immediate attention.

## Recommended Actions

1. **Immediate Remediation**: Address critical vulnerabilities within 24 hours
2. **Security Review**: Conduct manual code review for high-severity issues
3. **Testing**: Validate fixes with the provided proof-of-concept exploits
4. **Monitoring**: Implement continuous security monitoring

---
*Generated by METALFORGE AI - Autonomous Security Research Platform*
"""
        return summary

    def _compile_metrics(self) -> Dict[str, Any]:
        """Compile workflow performance metrics"""
        return {
            "total_duration": self.metrics.phase_durations.get("total", 0),
            "phase_durations": self.metrics.phase_durations,
            "vulnerabilities_found": self.metrics.vulnerabilities_found,
            "exploits_generated": self.metrics.exploits_generated,
            "performance_score": self._calculate_performance_score()
        }

    def _calculate_performance_score(self) -> float:
        """Calculate overall performance score"""
        if not self.metrics.phase_durations:
            return 0.0
            
        total_time = self.metrics.phase_durations.get("total", 1)
        findings_score = min(self.metrics.vulnerabilities_found * 10, 100)
        time_score = max(0, 100 - (total_time / 60))  # Penalize long runs
        
        return (findings_score + time_score) / 2

    async def _handle_workflow_error_with_ai(self, error: Exception, config: AnalysisConfig):
        """Enhanced error handling with AI-powered failure analysis"""
        logger.error(f"Workflow failed: {error}")
        
        if self.enable_ai_reasoning and hasattr(self.reasoning, 'analyze_failure_with_ai'):
            try:
                if RICH_AVAILABLE:
                    self.console.print("[yellow]🤖 Analyzing failure with AI...[/yellow]")
                
                failure_analysis = await self.reasoning.analyze_failure_with_ai(
                    component="workflow_orchestrator",
                    error=error,
                    context={
                        "repo_url": config.repo_url,
                        "framework": config.framework,
                        "focus": config.focus,
                        "zero_day_mode": getattr(config, 'zero_day_mode', False)
                    }
                )
                
                if failure_analysis and RICH_AVAILABLE:
                    self._display_ai_failure_analysis(failure_analysis)
                
            except Exception as ai_error:
                logger.warning(f"AI failure analysis failed: {ai_error}")
        
        # Fall back to standard error handling
        self._handle_workflow_error(error, config)

    def _display_ai_failure_analysis(self, failure_analysis):
        """Display AI failure analysis results"""
        if not RICH_AVAILABLE:
            logger.info(f"AI Failure Analysis: {failure_analysis}")
            return
            
        analysis_panel = Panel.fit(
            f"[bold red]🤖 AI Failure Analysis:[/bold red]\n"
            f"[bold yellow]Root Cause:[/bold yellow] {getattr(failure_analysis, 'root_cause', 'Unknown')}\n"
            f"[bold blue]Failure Type:[/bold blue] {getattr(failure_analysis, 'failure_type', 'Unknown')}\n"
            f"[bold green]Confidence:[/bold green] {getattr(failure_analysis, 'confidence', 0):.2f}\n"
            f"[bold cyan]Retry Strategy:[/bold cyan] {getattr(failure_analysis, 'retry_strategy', 'Unknown')}",
            title="🔍 AI Diagnosis",
            border_style="red"
        )
        self.console.print(analysis_panel)

    def _display_enhanced_workflow_header(self, config: AnalysisConfig):
        """Display workflow startup header"""
        if not RICH_AVAILABLE:
            logger.info(f"Starting analysis for: {config.repo_url}")
            logger.info(f"Framework: {config.framework}, Focus: {config.focus}")
            return
            
        header_table = Table(show_header=False, box=None)
        header_table.add_column("Setting", style="bold cyan")
        header_table.add_column("Value", style="white")
        
        header_table.add_row("Repository", config.repo_url)
        header_table.add_row("Framework", config.framework or "Auto-detection")
        header_table.add_row("Focus Areas", ", ".join(config.focus))
        header_table.add_row("Research Mode", "Enabled" if config.research_mode else "Disabled")
        header_table.add_row("Zero-Day Detection", "Enabled" if getattr(config, 'zero_day_mode', False) else "Disabled")
        header_table.add_row("AI Reasoning", "Enabled" if self.enable_ai_reasoning else "Disabled")
        header_table.add_row("Max Files", str(getattr(config, 'max_files', 1000)))
        header_table.add_row("Confidence Threshold", f"{getattr(config, 'confidence_threshold', 70)}%")
        
        self.console.print(Panel(
            header_table,
            title="[bold magenta]METALFORGE AI Enhanced Analysis Configuration[/bold magenta]",
            border_style="green",
            padding=(1, 2)
        ))

    def _display_enhanced_workflow_summary(self, result: Dict[str, Any]):
        """Display workflow completion summary"""
        if not RICH_AVAILABLE:
            report = result["report"]
            logger.info(f"Analysis completed: {report['summary']['total_vulnerabilities']} findings")
            return
            
        report = result["report"]
        metrics = result["metrics"]
        enhanced_features = result.get("enhanced_features", {})
        
        summary_table = Table(show_header=True, header_style="bold magenta")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="white")
        
        summary_table.add_row("Total Duration", f"{metrics['total_duration']:.2f}s")
        summary_table.add_row("Vulnerabilities Found", str(report['summary']['total_vulnerabilities']))
        summary_table.add_row("Critical Issues", str(report['summary']['critical_vulnerabilities']))
        summary_table.add_row("Exploits Generated", str(report['summary']['exploits_generated']))
        summary_table.add_row("Risk Level", report['summary']['risk_level'])
        summary_table.add_row("Performance Score", f"{metrics['performance_score']:.1f}/100")
        
        # Add zero-day detection results if enabled
        if enhanced_features.get("zero_day_detection"):
            summary_table.add_row("Zero-Day Candidates", str(enhanced_features.get("zero_day_count", 0)))
        
        self.console.print(Panel(
            summary_table,
            title=f"[bold green]🎉 {'Advanced Zero-Day' if enhanced_features.get('zero_day_detection') else 'Standard'} Analysis Complete![/bold green]",
            border_style="green",
            padding=(1, 2)
        ))

    def _handle_workflow_error(self, error: Exception, config: AnalysisConfig):
        """Handle workflow errors gracefully"""
        error_msg = f"Workflow failed for {config.repo_url}: {str(error)}"
        
        if RICH_AVAILABLE:
            error_panel = Panel(
                f"[bold red]Error:[/bold red] {str(error)}\n\n"
                f"[yellow]Please check the logs for detailed information.[/yellow]",
                title="[bold red]❌ Workflow Failed[/bold red]",
                border_style="red"
            )
            self.console.print(error_panel)
        
        logger.error(error_msg, exc_info=True)

    def quick_analyze(self, repo_url: str) -> Dict[str, Any]:
        """Quick analysis with default settings"""
        import asyncio
        return asyncio.run(self.execute_full_workflow(
            repo_url=repo_url,
            framework="generic",
            focus=["sqli", "xss"],
            research_mode=False,
            zero_day_mode=False,
            max_files=100,
            confidence_threshold=60
        ))


# Utility function for quick analysis
def quick_analyze(repo_url: str, api_key: str = None) -> Dict[str, Any]:
    """Quick analysis with default settings"""
    orchestrator = AnalysisOrchestrator(api_key=api_key)
    return orchestrator.quick_analyze(repo_url)

if __name__ == "__main__":
    # Example usage
    orchestrator = AnalysisOrchestrator()
    import asyncio
    
    # Test with a sample repository
    try:
        result = asyncio.run(orchestrator.execute_full_workflow(
            repo_url="https://github.com/example/php-app",
            framework="generic",
            focus=["sqli", "xss"],
            max_files=50
        ))
        print("Analysis completed successfully!")
    except Exception as e:
        print(f"Analysis failed: {e}")