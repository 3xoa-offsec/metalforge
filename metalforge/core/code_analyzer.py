# metalforge-ai/core/code_analyzer.py
# Advanced Multi-Layer Analysis Engine for METALFORGE AI
# Comprehensive static, semantic, context-aware, and AI-powered vulnerability detection

import logging
import os
import time
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import requests
import re

@dataclass
class AnalysisConfig:
    """Configuration for multi-layer code analysis"""
    focus_areas: List[str]
    vulnerability_types: Optional[List[str]] = None
    enable_parallel_processing: bool = True
    max_files_per_batch: int = 50
    confidence_threshold: float = 0.7
    include_patterns: List[str] = None
    exclude_patterns: List[str] = None
    analysis_depth: str = 'comprehensive'
    enable_ai_assistance: bool = True
    framework_specific_rules: Dict[str, Any] = None
    performance_settings: Dict[str, Any] = None
    
    def __post_init__(self):
        """Initialize default values for optional fields"""
        if self.vulnerability_types is None:
            self.vulnerability_types = ['sqli', 'xss', 'rce', 'lfi', 'csrf']
        if self.include_patterns is None:
            self.include_patterns = ['*.php', '*.phtml', '*.inc']
        if self.exclude_patterns is None:
            self.exclude_patterns = ['vendor/*', 'tests/*', 'node_modules/*']
        if self.framework_specific_rules is None:
            self.framework_specific_rules = {}
        if self.performance_settings is None:
            self.performance_settings = {
                'max_workers': 4,
                'timeout': 300,
                'memory_limit': '1G'
            }

@dataclass
class VulnerabilityFinding:
    """Structured vulnerability finding"""
    vulnerability_id: str
    type: str
    category: str
    severity: str
    confidence: int
    file_path: Path
    line_number: int
    code_snippet: str
    context: Dict[str, Any]
    analysis_layer: str
    timestamp: datetime

@dataclass
class AnalysisMetrics:
    """Performance and quality metrics for analysis"""
    total_files_analyzed: int
    analysis_duration: float
    findings_per_layer: Dict[str, int]
    average_confidence: float
    false_positive_estimate: float

# Import analysis plugins with fallbacks
try:
    from metalforge.plugins.static_analyzer import AdvancedStaticAnalyzer
    from metalforge.plugins.semantic_analyzer import AdvancedSemanticAnalyzer
    from metalforge.plugins.context_analyzer import DataFlowAnalyzer
    from metalforge.core.learning_engine import ContinuousLearningEngine
except ImportError:
    # Fallback implementations for development
    class AdvancedStaticAnalyzer:
        def analyze_file(self, file_path, vulnerability_types): 
            return []
        def scan_for_vulnerability_patterns(self, repo_path, vuln_types): 
            return {}
    
    class AdvancedSemanticAnalyzer:
        def analyze_code_semantics(self, code, context): 
            return []
        def detect_vulnerable_patterns(self, code, context): 
            return {}
    
    class DataFlowAnalyzer:
        def analyze_data_flow(self, file_path): 
            return []
        def analyze_codebase(self, repo_path): 
            return []
    
    class ContinuousLearningEngine:
        def __init__(self): 
            pass
        async def learn_from_analysis(self, results, feedback): 
            return {}

try:
    from rich.console import Console
    from rich.progress import (
        Progress, 
        SpinnerColumn, 
        TextColumn, 
        BarColumn, 
        TaskProgressColumn,
        MofNCompleteColumn,
        TimeElapsedColumn
    )
    from rich.panel import Panel
    from rich.table import Table
    from rich.syntax import Syntax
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

logger = logging.getLogger(__name__)

class AnalysisError(Exception):
    """Custom exception for analysis-related errors."""
    pass

class PHPMultiLayerAnalyzer:
    """
    Advanced multi-layer code analysis engine combining static, semantic, 
    context-aware, and architectural analysis techniques.
    """
    
    def __init__(self, cache_dir: str = "cache/analysis", max_workers: int = 4):
        """Initialize the advanced multi-layer analyzer."""
        self.console = Console() if RICH_AVAILABLE else Console()
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_workers = max_workers
        self.analysis_lock = threading.Lock()
        
        # Initialize analysis engines
        self.static_analyzer = AdvancedStaticAnalyzer()
        self.semantic_analyzer = AdvancedSemanticAnalyzer()
        self.context_analyzer = DataFlowAnalyzer()
        
        # Initialize vulnerability patterns
        self.vulnerability_patterns = self._initialize_vulnerability_patterns()
        
        # Initialize learning engine
        try:
            self.learning_engine = ContinuousLearningEngine()
        except:
            self.learning_engine = None
        
        logger.info(f"Advanced multi-layer analyzer initialized with {max_workers} workers")

    async def analyze_entire_codebase(self, repo_path: str, strategy: Dict) -> Dict[str, Any]:
        """Execute full codebase analysis asynchronously"""
        logger.info(f"Starting analysis of repository: {repo_path}")
        config = self._create_analysis_config(strategy)
        repo_path = Path(repo_path)
        
        if not repo_path.exists():
            raise ValueError(f"Repository path does not exist: {repo_path}")

        if RICH_AVAILABLE:
            self.console.print(Panel.fit(
                f"[bold cyan]Repository:[/bold cyan] {repo_path.name}\n"
                f"[bold cyan]Focus Areas:[/bold cyan] {', '.join(config.focus_areas)}\n"
                f"[bold cyan]Parallel Processing:[/bold cyan] {config.enable_parallel_processing}",
                title="🔍 Multi-Layer Code Analysis",
                border_style="blue"
            ))
        
        analysis_start = time.time()
        
        try:
            if RICH_AVAILABLE:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TaskProgressColumn(),
                    MofNCompleteColumn(),
                    TimeElapsedColumn(),
                    console=self.console,
                    expand=True
                ) as progress:
                    
                    # Phase 1: Preparation and File Discovery
                    task_prep = progress.add_task("[blue]Phase 1: Preparation...", total=3)
                    file_manifest = await self._prepare_analysis(repo_path, config, progress, task_prep)
                    
                    # Phase 2: Multi-Layer Analysis
                    task_analysis = progress.add_task("[green]Phase 2: Multi-layer analysis...", total=4)
                    layer_results = await self._execute_multi_layer_analysis(
                        repo_path, file_manifest, config, progress, task_analysis
                    )
                    
                    # Phase 3: Results Correlation and Prioritization
                    task_correlation = progress.add_task("[yellow]Phase 3: Correlation...", total=3)
                    correlated_findings = await self._correlate_findings(layer_results, config, progress, task_correlation)
                    
                    # Phase 4: Metrics and Reporting  
                    task_reporting = progress.add_task("[magenta]Phase 4: Reporting...", total=2)
                    analysis_results = await self._compile_analysis_results(
                        repo_path, correlated_findings, layer_results, analysis_start, progress, task_reporting
                    )
                    
                    # Phase 5: Continuous Learning (if enabled)
                    if self.learning_engine:
                        task_learning = progress.add_task("[purple]Phase 5: Learning...", total=1)
                        learning_results = await self.learning_engine.learn_from_analysis(
                            {"findings": [f.__dict__ for f in correlated_findings]},
                            feedback=None
                        )
                        analysis_results["learning_results"] = learning_results
                        progress.advance(task_learning)
                    
                return analysis_results
            else:
                # Fallback without rich progress
                file_manifest = await self._prepare_analysis_simple(repo_path, config)
                layer_results = await self._execute_multi_layer_analysis_simple(repo_path, file_manifest, config)
                correlated_findings = await self._correlate_findings_simple(layer_results, config)
                analysis_results = await self._compile_analysis_results_simple(
                    repo_path, correlated_findings, layer_results, analysis_start
                )
                return analysis_results
                
        except Exception as e:
            logger.error(f"Multi-layer analysis failed: {str(e)}")
            raise AnalysisError(f"Comprehensive analysis failed: {str(e)}") from e

    def analyze_entire_codebase_sync(self, repo_path: str, strategy: Dict) -> Dict[str, Any]:
        """Execute full codebase analysis synchronously"""
        import asyncio
        return asyncio.run(self.analyze_entire_codebase(repo_path, strategy))
        
    async def _prepare_analysis(self, repo_path: Path, config: AnalysisConfig, 
                         progress: Progress, task_id: int) -> Dict[str, List[Path]]:
        """Prepare analysis by discovering files and checking cache."""
        progress.update(task_id, description="[blue]Discovering PHP files...")
        
        # Discover PHP files
        php_files = self._discover_php_files(repo_path, config.max_files_per_batch)
        
        progress.advance(task_id)
        progress.update(task_id, description="[blue]Checking analysis cache...")
        
        # Check cache for previous analyses
        cached_analysis = None
        if config.cache_results:
            cached_analysis = self._get_cached_analysis(repo_path, php_files)
        
        progress.advance(task_id)
        progress.update(task_id, description="[blue]Preparing file manifest...")
        
        # Create file manifest with metadata
        file_manifest = {
            'php_files': php_files,
            'total_files': len(php_files),
            'file_hashes': self._calculate_file_hashes(php_files),
            'cached_analysis_available': cached_analysis is not None
        }
        
        progress.advance(task_id)
        
        return file_manifest

    async def _prepare_analysis_simple(self, repo_path: Path, config: AnalysisConfig) -> Dict[str, List[Path]]:
        """Simple preparation without rich progress"""
        php_files = self._discover_php_files(repo_path, config.max_files_per_batch)
        
        file_manifest = {
            'php_files': php_files,
            'total_files': len(php_files),
            'file_hashes': self._calculate_file_hashes(php_files),
            'cached_analysis_available': False
        }
        
        return file_manifest

    async def _execute_multi_layer_analysis(self, repo_path: Path, file_manifest: Dict,
                                    config: AnalysisConfig, progress: Progress, 
                                    task_id: int) -> Dict[str, List[VulnerabilityFinding]]:
        """Execute analysis across all layers."""
        layer_results = {
            'static': [],
            'semantic': [],
            'context': []
        }
        
        php_files = file_manifest['php_files']
        
        # Layer 1: Static Analysis
        progress.update(task_id, description="[green]Static analysis...")
        layer_results['static'] = self._perform_static_analysis(php_files, config)
        progress.advance(task_id)
        
        # Layer 2: Semantic Analysis
        progress.update(task_id, description="[green]Semantic analysis...")
        layer_results['semantic'] = self._perform_semantic_analysis(php_files, config)
        progress.advance(task_id)
        
        # Layer 3: Context Analysis
        progress.update(task_id, description="[green]Context analysis...")
        layer_results['context'] = self._perform_context_analysis(php_files, repo_path, config)
        progress.advance(task_id)
        
        return layer_results

    async def _execute_multi_layer_analysis_simple(self, repo_path: Path, file_manifest: Dict,
                                            config: AnalysisConfig) -> Dict[str, List[VulnerabilityFinding]]:
        """Simple multi-layer analysis without rich progress"""
        layer_results = {
            'static': [],
            'semantic': [],
            'context': []
        }
        
        php_files = file_manifest['php_files']
        
        logger.info("Performing static analysis...")
        layer_results['static'] = self._perform_static_analysis(php_files, config)
        
        logger.info("Performing semantic analysis...")
        layer_results['semantic'] = self._perform_semantic_analysis(php_files, config)
        
        logger.info("Performing context analysis...")
        layer_results['context'] = self._perform_context_analysis(php_files, repo_path, config)
        
        return layer_results

    def _perform_static_analysis(self, php_files: List[Path], 
                               config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Perform static pattern-based analysis."""
        findings = []
        
        if config.enable_parallel_processing:
            # Parallel processing for large codebases
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_file = {
                    executor.submit(self._analyze_single_file_static, file_path, config): file_path 
                    for file_path in php_files
                }
                
                for future in as_completed(future_to_file):
                    try:
                        file_findings = future.result()
                        findings.extend(file_findings)
                    except Exception as e:
                        logger.warning(f"Static analysis failed for file: {e}")
        else:
            # Sequential processing
            for file_path in php_files:
                try:
                    file_findings = self._analyze_single_file_static(file_path, config)
                    findings.extend(file_findings)
                except Exception as e:
                    logger.warning(f"Static analysis failed for {file_path}: {e}")
        
        return findings

    def _analyze_single_file_static(self, file_path: Path, 
                                  config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Analyze a single file using static patterns."""
        findings = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                line_findings = self._analyze_line_static(file_path, line_num, line, config)
                findings.extend(line_findings)
                
        except Exception as e:
            logger.warning(f"Failed to analyze {file_path}: {e}")
            
        return findings

    def _analyze_line_static(self, file_path: Path, line_num: int, 
                           line: str, config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Analyze a single line for static patterns."""
        findings = []
        
        for vuln_type, patterns in self.vulnerability_patterns.items():
            if vuln_type not in config.focus_areas and config.focus_areas:
                continue
                
            for pattern in patterns.get('patterns', []):
                if re.search(pattern, line, re.IGNORECASE):
                    finding = VulnerabilityFinding(
                        vulnerability_id=self._generate_vuln_id(file_path, line_num, vuln_type),
                        type=vuln_type,
                        category=patterns['category'],
                        severity=patterns['severity'],
                        confidence=patterns.get('base_confidence', 70),
                        file_path=file_path,
                        line_number=line_num,
                        code_snippet=line.strip(),
                        context={
                            'pattern_matched': pattern,
                            'analysis_method': 'static_pattern'
                        },
                        analysis_layer='static',
                        timestamp=datetime.now()
                    )
                    
                    # Apply confidence adjustments
                    finding.confidence = self._adjust_confidence(finding, line)
                    
                    if finding.confidence >= config.confidence_threshold:
                        findings.append(finding)
                    
                    break  # One pattern match per vulnerability type per line
        
        return findings

    def _perform_semantic_analysis(self, php_files: List[Path],
                                 config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Perform AI-powered semantic analysis."""
        findings = []
        
        # Limit files for semantic analysis (computationally expensive)
        files_to_analyze = php_files[:min(50, len(php_files))]
        
        for file_path in files_to_analyze:
            try:
                content = file_path.read_text(encoding='utf-8', errors='ignore')
                
                # Analyze code semantics  
                semantic_findings = self.semantic_analyzer.analyze_code_semantics(
                    content, 
                    context={'file_path': str(file_path), 'focus_areas': config.focus_areas}
                )
                
                for finding_data in semantic_findings:
                    finding = VulnerabilityFinding(
                        vulnerability_id=self._generate_vuln_id(file_path, finding_data.get('line', 0), finding_data.get('type')),
                        type=finding_data.get('type', 'Unknown'),
                        category=finding_data.get('category', 'Semantic'),
                        severity=finding_data.get('severity', 'Medium'),
                        confidence=finding_data.get('confidence', 75),
                        file_path=file_path,
                        line_number=finding_data.get('line', 0),
                        code_snippet=finding_data.get('code_snippet', ''),
                        context={
                            'ai_analysis': True,
                            'semantic_context': finding_data.get('context', {})
                        },
                        analysis_layer='semantic',
                        timestamp=datetime.now()
                    )
                    
                    if finding.confidence >= config.confidence_threshold:
                        findings.append(finding)
                        
            except Exception as e:
                logger.warning(f"Semantic analysis failed for {file_path}: {e}")
        
        return findings

    def _perform_context_analysis(self, php_files: List[Path], repo_path: Path,
                                config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Perform context-aware data flow analysis."""
        findings = []
        
        for file_path in php_files:
            try:
                # Analyze data flow and context
                context_findings = self.context_analyzer.analyze_data_flow(file_path)
                
                for finding_data in context_findings:
                    finding = VulnerabilityFinding(
                        vulnerability_id=self._generate_vuln_id(file_path, finding_data.get('line', 0), finding_data.get('type')),
                        type=finding_data.get('type', 'Data Flow'),
                        category='Contextual',
                        severity=finding_data.get('severity', 'High'),
                        confidence=finding_data.get('confidence', 80),
                        file_path=file_path,
                        line_number=finding_data.get('line', 0),
                        code_snippet=finding_data.get('sink_code', ''),
                        context={
                            'source': finding_data.get('source'),
                            'sink': finding_data.get('sink'),
                            'data_flow': finding_data.get('flow_path', [])
                        },
                        analysis_layer='context',
                        timestamp=datetime.now()
                    )
                    
                    if finding.confidence >= config.confidence_threshold:
                        findings.append(finding)
                        
            except Exception as e:
                logger.warning(f"Context analysis failed for {file_path}: {e}")
        
        return findings

    async def _correlate_findings(self, layer_results: Dict[str, List[VulnerabilityFinding]],
                          config: AnalysisConfig, progress: Progress, task_id: int) -> List[VulnerabilityFinding]:
        """Correlate findings across analysis layers."""
        progress.update(task_id, description="[yellow]Correlating findings...")
        
        all_findings = []
        for layer_findings in layer_results.values():
            all_findings.extend(layer_findings)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Deduplicating findings...")
        
        # Remove duplicates based on file, line, and type
        unique_findings = self._deduplicate_findings(all_findings)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Prioritizing findings...")
        
        # Prioritize findings by severity and confidence
        prioritized_findings = self._prioritize_findings(unique_findings, config)
        
        progress.advance(task_id)
        
        return prioritized_findings

    async def _correlate_findings_simple(self, layer_results: Dict[str, List[VulnerabilityFinding]],
                                  config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Simple correlation without rich progress"""
        all_findings = []
        for layer_findings in layer_results.values():
            all_findings.extend(layer_findings)
        
        unique_findings = self._deduplicate_findings(all_findings)
        prioritized_findings = self._prioritize_findings(unique_findings, config)
        
        return prioritized_findings

    def _deduplicate_findings(self, findings: List[VulnerabilityFinding]) -> List[VulnerabilityFinding]:
        """Remove duplicate findings across analysis layers."""
        seen = set()
        unique_findings = []
        
        for finding in findings:
            # Create unique key based on file, line, and vulnerability type
            key = (str(finding.file_path), finding.line_number, finding.type)
            
            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)
            else:
                # Merge confidence from duplicate findings
                existing = next(f for f in unique_findings if 
                               (str(f.file_path), f.line_number, f.type) == key)
                existing.confidence = max(existing.confidence, finding.confidence)
        
        return unique_findings

    def _prioritize_findings(self, findings: List[VulnerabilityFinding],
                           config: AnalysisConfig) -> List[VulnerabilityFinding]:
        """Prioritize findings based on severity and confidence."""
        severity_weights = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
        
        def priority_score(finding: VulnerabilityFinding) -> float:
            base_score = severity_weights.get(finding.severity, 1) * finding.confidence
            
            # Boost score for findings confirmed by multiple layers
            layer_boost = 1.0
            if finding.analysis_layer == 'context':
                layer_boost = 1.2  # Context analysis is more reliable
            
            return base_score * layer_boost
        
        return sorted(findings, key=priority_score, reverse=True)

    async def _compile_analysis_results(self, repo_path: Path, 
                                correlated_findings: List[VulnerabilityFinding],
                                layer_results: Dict[str, List[VulnerabilityFinding]],
                                analysis_start: float, progress: Progress, 
                                task_id: int) -> Dict[str, Any]:
        """Compile comprehensive analysis results."""
        progress.update(task_id, description="[magenta]Calculating metrics...")
        
        analysis_duration = time.time() - analysis_start
        metrics = self._calculate_analysis_metrics(correlated_findings, layer_results, analysis_duration)
        
        progress.advance(task_id)
        progress.update(task_id, description="[magenta]Generating report...")
        
        # Compile final results
        results = {
            'metadata': {
                'analyzed_at': datetime.now().isoformat(),
                'repository_path': str(repo_path),
                'analysis_duration_seconds': round(analysis_duration, 2),
                'analysis_version': '1.0'
            },
            'summary': {
                'total_findings': len(correlated_findings),
                'findings_by_severity': self._group_findings_by_severity(correlated_findings),
                'findings_by_category': self._group_findings_by_category(correlated_findings),
                'analysis_metrics': metrics.__dict__
            },
            'findings': [
                {
                    'id': finding.vulnerability_id,
                    'type': finding.type,
                    'category': finding.category,
                    'severity': finding.severity,
                    'confidence': finding.confidence,
                    'file': str(finding.file_path.relative_to(repo_path)),
                    'line': finding.line_number,
                    'code_snippet': finding.code_snippet,
                    'analysis_layer': finding.analysis_layer,
                    'context': finding.context
                }
                for finding in correlated_findings
            ],
            'layer_breakdown': {
                layer: len(findings) for layer, findings in layer_results.items()
            }
        }
        
        # Add learning results if available
        if hasattr(self, 'learning_engine') and self.learning_engine:
            results['learning_enabled'] = True
        
        progress.advance(task_id)
        
        # Display analysis summary
        self._display_analysis_summary(results)
        
        return results

    async def _compile_analysis_results_simple(self, repo_path: Path, 
                                        correlated_findings: List[VulnerabilityFinding],
                                        layer_results: Dict[str, List[VulnerabilityFinding]],
                                        analysis_start: float) -> Dict[str, Any]:
        """Simple compilation without rich progress"""
        analysis_duration = time.time() - analysis_start
        metrics = self._calculate_analysis_metrics(correlated_findings, layer_results, analysis_duration)
        
        results = {
            'metadata': {
                'analyzed_at': datetime.now().isoformat(),
                'repository_path': str(repo_path),
                'analysis_duration_seconds': round(analysis_duration, 2),
                'analysis_version': '1.0'
            },
            'summary': {
                'total_findings': len(correlated_findings),
                'findings_by_severity': self._group_findings_by_severity(correlated_findings),
                'findings_by_category': self._group_findings_by_category(correlated_findings),
                'analysis_metrics': metrics.__dict__
            },
            'findings': [
                {
                    'id': finding.vulnerability_id,
                    'type': finding.type,
                    'category': finding.category,
                    'severity': finding.severity,
                    'confidence': finding.confidence,
                    'file': str(finding.file_path.relative_to(repo_path)),
                    'line': finding.line_number,
                    'code_snippet': finding.code_snippet,
                    'analysis_layer': finding.analysis_layer,
                    'context': finding.context
                }
                for finding in correlated_findings
            ],
            'layer_breakdown': {
                layer: len(findings) for layer, findings in layer_results.items()
            }
        }
        
        # Simple console output
        logger.info(f"Analysis completed: {len(correlated_findings)} findings")
        logger.info(f"Duration: {analysis_duration:.2f}s")
        
        return results

    def _calculate_analysis_metrics(self, findings: List[VulnerabilityFinding],
                                  layer_results: Dict[str, List[VulnerabilityFinding]],
                                  duration: float) -> AnalysisMetrics:
        """Calculate analysis performance and quality metrics."""
        total_files = sum(len(files) for files in layer_results.values()) / 4  # Approximate
        
        findings_per_layer = {
            layer: len(layer_findings) for layer, layer_findings in layer_results.items()
        }
        
        avg_confidence = (
            sum(f.confidence for f in findings) / len(findings) 
            if findings else 0
        )
        
        # Estimate false positive rate based on confidence scores
        low_confidence_count = len([f for f in findings if f.confidence < 60])
        false_positive_estimate = (low_confidence_count / len(findings)) * 100 if findings else 0
        
        return AnalysisMetrics(
            total_files_analyzed=int(total_files),
            analysis_duration=duration,
            findings_per_layer=findings_per_layer,
            average_confidence=round(avg_confidence, 1),
            false_positive_estimate=round(false_positive_estimate, 1)
        )

    def _group_findings_by_severity(self, findings: List[VulnerabilityFinding]) -> Dict[str, int]:
        """Group findings by severity level."""
        severities = ['Critical', 'High', 'Medium', 'Low']
        return {sev: len([f for f in findings if f.severity == sev]) for sev in severities}

    def _group_findings_by_category(self, findings: List[VulnerabilityFinding]) -> Dict[str, int]:
        """Group findings by vulnerability category."""
        categories = set(f.category for f in findings)
        return {cat: len([f for f in findings if f.category == cat]) for cat in categories}

    def _discover_php_files(self, repo_path: Path, max_files: int) -> List[Path]:
        """Discover PHP files in the repository with limits."""
        php_files = []
        
        for root, dirs, files in os.walk(repo_path):
            # Skip common directories that don't contain application code
            skip_dirs = {'.git', 'node_modules', 'vendor', 'cache', 'logs', 'tmp'}
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            
            for file in files:
                if file.endswith('.php'):
                    php_files.append(Path(root) / file)
                    
                    # Limit number of files for performance
                    if len(php_files) >= max_files:
                        logger.warning(f"Reached file limit of {max_files}, stopping discovery")
                        return php_files
        
        return php_files

    def _calculate_file_hashes(self, file_paths: List[Path]) -> Dict[str, str]:
        """Calculate file hashes for cache invalidation."""
        hashes = {}
        
        for file_path in file_paths[:1000]:  # Limit to first 1000 files
            try:
                content = file_path.read_text(encoding='utf-8', errors='ignore')
                file_hash = hashlib.md5(content.encode()).hexdigest()
                hashes[str(file_path)] = file_hash
            except Exception:
                continue
        
        return hashes

    def _get_cached_analysis(self, repo_path: Path, php_files: List[Path]) -> Optional[Dict]:
        """Retrieve cached analysis results if available and valid."""
        repo_hash = hashlib.md5(str(repo_path).encode()).hexdigest()
        cache_file = self.cache_dir / f"{repo_hash}.json"
        
        if not cache_file.exists():
            return None
        
        try:
            with open(cache_file, 'r') as f:
                cached_data = json.load(f)
            
            # Check if cache is still valid (files haven't changed)
            current_hashes = self._calculate_file_hashes(php_files)
            if cached_data.get('file_hashes') == current_hashes:
                return cached_data.get('analysis_results')
        
        except Exception as e:
            logger.warning(f"Cache validation failed: {e}")
        
        return None

    def _create_analysis_config(self, strategy: Dict) -> AnalysisConfig:
        """Create analysis configuration from strategy."""
        return AnalysisConfig(
            focus_areas=strategy.get('focus_areas', ['sqli', 'xss']),
            vulnerability_types=strategy.get('vulnerability_types', ['sql_injection', 'xss']),
            confidence_threshold=strategy.get('confidence_threshold', 60),
            max_files_per_batch=strategy.get('max_files', 1000),
            enable_parallel_processing=strategy.get('parallel_processing', True),
            include_patterns=['*.php', '*.phtml', '*.inc'],
            exclude_patterns=['vendor/*', 'tests/*', 'node_modules/*'],
            analysis_depth=strategy.get('analysis_depth', 'comprehensive'),
            enable_ai_assistance=strategy.get('enable_ai', True),
            framework_specific_rules=strategy.get('framework_specific_rules', {}),
            performance_settings={
                'max_workers': strategy.get('max_workers', 4),
                'timeout': strategy.get('timeout', 300),
                'memory_limit': strategy.get('memory_limit', '1G')
            }
        )

    def _initialize_vulnerability_patterns(self) -> Dict[str, Any]:
        """Initialize comprehensive vulnerability detection patterns."""
        return {
            'sql_injection': {
                'category': 'Injection',
                'severity': 'Critical',
                'base_confidence': 85,
                'patterns': [
                    r'mysql_query\s*\(\s*[^)]*\$\w+',
                    r'mysqli_query\s*\(\s*[^)]*\$\w+',
                    r'->query\s*\(\s*[^)]*\$\w+',
                    r'SELECT\s+.*\$\w+',
                    r'INSERT\s+.*\$\w+',
                    r'UPDATE\s+.*\$\w+',
                    r'DELETE\s+.*\$\w+',
                    r'\$.*\s*=\s*["\'].*SELECT.*\$\w+',
                    r'\$.*\s*=\s*["\'].*INSERT.*\$\w+',
                    r'\$.*\s*=\s*["\'].*UPDATE.*\$\w+',
                    r'\$.*\s*=\s*["\'].*DELETE.*\$\w+'
                ]
            },
            'xss': {
                'category': 'XSS',
                'severity': 'High',
                'base_confidence': 80,
                'patterns': [
                    r'echo\s+\$\w+',
                    r'print\s+\$\w+',
                    r'<\?=\s*\$\w+',
                    r'echo\s*\$.+?;',
                    r'print\s*\$.+?;',
                    r'printf\s*\(\s*[^)]*\$\w+',
                    r'sprintf\s*\(\s*[^)]*\$\w+'
                ]
            },
            'command_injection': {
                'category': 'Injection',
                'severity': 'Critical',
                'base_confidence': 90,
                'patterns': [
                    r'system\s*\(\s*[^)]*\$\w+',
                    r'exec\s*\(\s*[^)]*\$\w+',
                    r'passthru\s*\(\s*[^)]*\$\w+',
                    r'shell_exec\s*\(\s*[^)]*\$\w+',
                    r'`.*\$\w+.*`'
                ]
            },
            'file_inclusion': {
                'category': 'File Access',
                'severity': 'High',
                'base_confidence': 75,
                'patterns': [
                    r'include\s*\(\s*[^)]*\$\w+',
                    r'require\s*\(\s*[^)]*\$\w+',
                    r'include_once\s*\(\s*[^)]*\$\w+',
                    r'require_once\s*\(\s*[^)]*\$\w+',
                    r'file_get_contents\s*\(\s*[^)]*\$\w+',
                    r'fopen\s*\(\s*[^)]*\$\w+'
                ]
            },
            'unserialize': {
                'category': 'Injection',
                'severity': 'High',
                'base_confidence': 85,
                'patterns': [
                    r'unserialize\s*\(\s*[^)]*\$\w+'
                ]
            },
            'eval': {
                'category': 'Code Injection',
                'severity': 'Critical',
                'base_confidence': 95,
                'patterns': [
                    r'eval\s*\(\s*[^)]*\$\w+',
                    r'assert\s*\(\s*[^)]*\$\w+',
                    r'create_function\s*\(\s*[^)]*\$\w+'
                ]
            }
        }

    def _generate_vuln_id(self, file_path: Path, line_num: int, vuln_type: str) -> str:
        """Generate unique vulnerability ID."""
        base_str = f"{file_path}{line_num}{vuln_type}{datetime.now().timestamp()}"
        return hashlib.md5(base_str.encode()).hexdigest()[:12]

    def _adjust_confidence(self, finding: VulnerabilityFinding, line: str) -> int:
        """Adjust confidence based on context and patterns."""
        confidence = finding.confidence
        
        # Boost confidence for specific dangerous patterns
        dangerous_indicators = [
            '$_GET', '$_POST', '$_REQUEST', '$_COOKIE'
        ]
        
        if any(indicator in line for indicator in dangerous_indicators):
            confidence = min(100, confidence + 10)
        
        # Reduce confidence for commented code
        if line.strip().startswith('//') or line.strip().startswith('#'):
            confidence = max(0, confidence - 30)
        
        # Boost confidence for direct user input usage
        if any(pattern in line for pattern in ['$_GET[', '$_POST[', '$_REQUEST[']):
            confidence = min(100, confidence + 15)
            
        # Reduce confidence if sanitization functions are present
        sanitization_functions = [
            'htmlspecialchars', 'strip_tags', 'addslashes', 
            'mysql_real_escape_string', 'mysqli_real_escape_string',
            'filter_var', 'intval', 'floatval'
        ]
        if any(func in line for func in sanitization_functions):
            confidence = max(0, confidence - 20)
        
        return confidence

    def _display_analysis_summary(self, results: Dict[str, Any]):
        """Display analysis summary in rich format."""
        if not RICH_AVAILABLE:
            # Simple console output
            summary = results['summary']
            logger.info(f"Analysis Summary:")
            logger.info(f"Total Findings: {summary['total_findings']}")
            logger.info(f"Critical Issues: {summary['findings_by_severity']['Critical']}")
            logger.info(f"High Severity: {summary['findings_by_severity']['High']}")
            logger.info(f"Average Confidence: {summary['analysis_metrics']['average_confidence']}%")
            return
            
        summary = results['summary']
        metrics = summary['analysis_metrics']
        
        table = Table(title="📊 Multi-Layer Analysis Summary", show_header=True, header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Total Findings", str(summary['total_findings']))
        table.add_row("Critical Issues", str(summary['findings_by_severity']['Critical']))
        table.add_row("High Severity", str(summary['findings_by_severity']['High']))
        table.add_row("Average Confidence", f"{metrics['average_confidence']}%")
        table.add_row("Analysis Duration", f"{metrics['analysis_duration']:.2f}s")
        table.add_row("Files Analyzed", str(metrics['total_files_analyzed']))
        
        self.console.print(Panel(table, border_style="green"))
        
        # Display layer breakdown
        layer_table = Table(title="🔍 Analysis Layer Breakdown", show_header=True, header_style="bold blue")
        layer_table.add_column("Layer", style="cyan")
        layer_table.add_column("Findings", style="white")
        
        for layer, count in results['layer_breakdown'].items():
            layer_table.add_row(layer.title(), str(count))
        
        self.console.print(Panel(layer_table, border_style="blue"))
        
        # Display top findings if any
        if results['findings']:
            top_findings = sorted(
                results['findings'], 
                key=lambda x: (x.get('severity', 'Low'), x.get('confidence', 0)), 
                reverse=True
            )[:5]
            
            findings_table = Table(title="🚨 Top Vulnerabilities", show_header=True, header_style="bold red")
            findings_table.add_column("Type", style="cyan")
            findings_table.add_column("Severity", style="white")
            findings_table.add_column("Confidence", style="white")
            findings_table.add_column("File", style="white")
            
            for finding in top_findings:
                severity_color = {
                    'Critical': 'red',
                    'High': 'yellow', 
                    'Medium': 'blue',
                    'Low': 'green'
                }.get(finding.get('severity', 'Low'), 'white')
                
                findings_table.add_row(
                    finding.get('type', 'Unknown'),
                    f"[{severity_color}]{finding.get('severity', 'Unknown')}[/{severity_color}]",
                    f"{finding.get('confidence', 0)}%",
                    finding.get('file', 'Unknown')[:30] + "..." if len(finding.get('file', '')) > 30 else finding.get('file', 'Unknown')
                )
            
            self.console.print(Panel(findings_table, border_style="red"))

    def _load_framework_patterns(self, framework: str) -> Dict[str, Any]:
        """Load vulnerability patterns specific to a framework"""
        try:
            # Try to load from knowledge base
            patterns_file = Path(__file__).parent.parent / 'knowledge' / f'{framework}_patterns.json'
            if patterns_file.exists():
                with open(patterns_file) as f:
                    return json.load(f)
            # Fall back to default patterns
            return {
                'sqli': ['mysql_query', 'mysqli_query', 'PDO::query'],
                'xss': ['echo', 'print', 'printf'],
                'rce': ['eval', 'exec', 'system', 'shell_exec'],
                'lfi': ['include', 'require', 'include_once', 'require_once'],
                'csrf': ['$_POST', '$_GET', '$_REQUEST']
            }
        except Exception as e:
            logger.warning(f"Failed to load {framework} patterns: {e}")
            return {}
            
    def _load_framework_rules(self, framework: str) -> Dict[str, Any]:
        """Load analysis rules specific to a framework"""
        try:
            # Try to load from knowledge base
            rules_file = Path(__file__).parent.parent / 'knowledge' / f'{framework}_rules.json'
            if rules_file.exists():
                with open(rules_file) as f:
                    return json.load(f)
            # Fall back to default rules
            return {
                'validation_functions': ['htmlspecialchars', 'strip_tags'],
                'sanitization_functions': ['mysql_real_escape_string', 'addslashes'],
                'security_headers': ['X-Frame-Options', 'Content-Security-Policy'],
                'secure_functions': ['password_hash', 'random_bytes']
            }
        except Exception as e:
            logger.warning(f"Failed to load {framework} rules: {e}")
            return {}

    def quick_scan(self, repo_path: str) -> Dict[str, Any]:
        """
        Perform quick scan with default settings for immediate results.
        
        Args:
            repo_path: Path to repository to scan
            
        Returns:
            Quick scan results
        """
        strategy = {
            'focus_areas': ['sql_injection', 'xss', 'command_injection'],
            'vulnerability_types': ['sql_injection', 'xss', 'command_injection'],
            'confidence_threshold': 60,
            'max_files': 100,
            'parallel_processing': True,
            'enable_ai': False
        }
        
        return self.analyze_entire_codebase_sync(repo_path, strategy)

    def get_analysis_stats(self) -> Dict[str, Any]:
        """Get statistics about the analyzer's performance and patterns."""
        return {
            'vulnerability_patterns': len(self.vulnerability_patterns),
            'pattern_categories': list(self.vulnerability_patterns.keys()),
            'max_workers': self.max_workers,
            'cache_directory': str(self.cache_dir),
            'analyzer_version': '1.0'
        }

    def test_patterns(self, test_code: str) -> List[Dict[str, Any]]:
        """
        Test vulnerability patterns against sample code.
        
        Args:
            test_code: PHP code to test
            
        Returns:
            List of detected vulnerabilities
        """
        findings = []
        lines = test_code.split('\n')
        
        config = AnalysisConfig(
            focus_areas=list(self.vulnerability_patterns.keys()),
            vulnerability_types=list(self.vulnerability_patterns.keys()),
            confidence_threshold=60
        )
        
        for line_num, line in enumerate(lines, 1):
            # Create a dummy file path for testing
            test_file = Path("/test/file.php")
            line_findings = self._analyze_line_static(test_file, line_num, line, config)
            findings.extend(line_findings)
        
        return [
            {
                'type': f.type,
                'severity': f.severity,
                'confidence': f.confidence,
                'line': f.line_number,
                'code_snippet': f.code_snippet,
                'pattern_matched': f.context.get('pattern_matched', 'Unknown')
            }
            for f in findings
        ]


class OllamaSemanticAnalyzer:
    """Semantic analyzer using local Ollama API"""
    def __init__(self, model: str = "llama2", host: str = "http://localhost:11434"):
        self.model = model
        self.host = host.rstrip('/')

    def analyze_code_semantics(self, code: str, context: dict) -> list:
        prompt = (
            "You are a security code auditor. Analyze the following PHP code for vulnerabilities. "
            "Return a JSON array of findings, each with: type, category, severity, confidence, line, code_snippet, context.\n"
            f"Code:\n{code}\n"
        )
        try:
            response = requests.post(
                f"{self.host}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False
                },
                timeout=30
            )
            response.raise_for_status()
            result = response.json()
            # Ollama returns output in 'response' or 'message' field
            output = result.get('response') or result.get('message') or ''
            # Try to parse JSON array from output
            import json as _json
            findings = []
            try:
                findings = _json.loads(output)
            except Exception:
                # If not valid JSON, fallback to empty
                findings = []
            return findings
        except Exception as e:
            logger.warning(f"Ollama semantic analysis failed: {e}")
            return []


class GemmaSemanticAnalyzer:
    """Semantic analyzer using Google Gemma API"""
    def __init__(self, api_key: str):
        """Initialize Gemma-based semantic analyzer."""
        self.api_key = api_key
        if api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=api_key)
                self.model = genai.GenerativeModel('gemma-3-27b-it')
                self.safety_settings = {
                    "HARM_CATEGORY_DANGEROUS": "BLOCK_NONE",
                    "HARM_CATEGORY_HARASSMENT": "BLOCK_NONE",
                    "HARM_CATEGORY_HATE_SPEECH": "BLOCK_NONE",
                    "HARM_CATEGORY_SEXUALLY_EXPLICIT": "BLOCK_NONE",
                    "HARM_CATEGORY_DANGEROUS_CONTENT": "BLOCK_NONE"
                }
                logger.info("✅ Gemma semantic analyzer initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize Gemma: {e}")
                raise

    async def analyze_code_semantics(self, code: str, context: dict) -> list:
        """Analyze code for vulnerabilities using Gemma API."""
        prompt = (
            "You are an expert security code auditor. Analyze this PHP code for vulnerabilities.\n"
            "Return only a JSON array of findings with these fields:\n"
            "- type: vulnerability type (sqli, xss, rce, etc)\n"
            "- category: security category\n"
            "- severity: high/medium/low\n"
            "- confidence: 0-100\n"
            "- line: line number\n"
            "- code_snippet: vulnerable code\n"
            "- context: relevant context\n\n"
            f"Code to analyze:\n```php\n{code}\n```\n\n"
            f"File: {context.get('file_path', 'unknown')}\n"
        )

        try:
            response = await self.model.generate_content_async(prompt, safety_settings=self.safety_settings)
            output = response.text
            if output:
                try:
                    findings = json.loads(output)
                    if not isinstance(findings, list):
                        findings = [findings]
                    return findings
                except json.JSONDecodeError:
                    # Try to extract JSON from text response
                    import re
                    json_match = re.search(r'\[.*\]', output, re.DOTALL)
                    if json_match:
                        try:
                            findings = json.loads(json_match.group())
                            return findings
                        except:
                            pass
            return []
        except Exception as e:
            logger.warning(f"Gemma semantic analysis failed: {e}")
            return []


# Utility function for quick analysis
def quick_analyze(repo_path: str) -> Dict[str, Any]:
    """Perform quick analysis with default settings."""
    analyzer = PHPMultiLayerAnalyzer()
    strategy = {
        'focus_areas': ['sqli', 'xss'],
        'confidence_threshold': 60,
        'max_files': 500,
        'parallel_processing': True
    }
    return analyzer.analyze_entire_codebase_sync(repo_path, strategy)


def test_vulnerability_detection():
    """Test function to verify vulnerability detection is working."""
    analyzer = PHPMultiLayerAnalyzer(max_workers=2)
    
    # Test with vulnerable code patterns
    test_cases = [
        {
            'name': 'SQL Injection',
            'code': """<?php
$user_input = $_GET['id'];
$query = "SELECT * FROM users WHERE id = " . $user_input;
$result = mysql_query($query);
?>"""
        },
        {
            'name': 'XSS',
            'code': """<?php
$name = $_POST['name'];
echo "Hello " . $name;
?>"""
        },
        {
            'name': 'Command Injection', 
            'code': """<?php
$filename = $_GET['file'];
system("cat " . $filename);
?>"""
        },
        {
            'name': 'File Inclusion',
            'code': """<?php
$page = $_GET['page'];
include($page . '.php');
?>"""
        }
    ]
    
    print("🧪 Testing Vulnerability Detection Patterns...")
    
    for test_case in test_cases:
        print(f"\n🔍 Testing: {test_case['name']}")
        findings = analyzer.test_patterns(test_case['code'])
        
        if findings:
            for finding in findings:
                print(f"   ✅ Detected: {finding['type']} (Confidence: {finding['confidence']}%)")
                print(f"      Code: {finding['code_snippet']}")
        else:
            print(f"   ❌ No vulnerabilities detected")
    
    return len(findings) > 0


if __name__ == "__main__":
    # Test the analyzer
    analyzer = PHPMultiLayerAnalyzer(max_workers=2)
    
    # Test with sample strategy
    test_strategy = {
        'focus_areas': ['sql_injection', 'xss'],
        'vulnerability_types': ['sql_injection', 'xss'],
        'confidence_threshold': 70,
        'max_files': 100,
        'parallel_processing': True
    }
    
    print("Multi-layer analyzer ready for testing!")
    
    # Run pattern detection test
    test_vulnerability_detection()
    
    # Show analyzer stats
    stats = analyzer.get_analysis_stats()
    print(f"\n📊 Analyzer Statistics:")
    print(f"   Patterns: {stats['vulnerability_patterns']}")
    print(f"   Categories: {', '.join(stats['pattern_categories'])}")