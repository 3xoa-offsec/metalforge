# metalforge-ai/plugins/static_analyzer.py
# Advanced Pattern-Based Detection Module for METALFORGE AI
# Enhanced static analysis with knowledge base integration and CodeBERT preparation

import logging
import os
import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass
from collections import defaultdict

from metalforge.plugins.base_analyzer import BaseAnalyzer, AnalyzerConfig

from metalforge.utils.logger import get_logger

logger = get_logger(__name__)

# Default vulnerability patterns
DEFAULT_PATTERNS = {
    'sqli': [
        r'mysqli?_query\s*\(\s*[^,]*\$[^,]+\)',
        r'(?i)\$[^\s]+\s*=\s*mysql_escape_string\s*\(',
        r'(?i)SELECT\s+.*\$[^\s]+.*\bFROM\b',
        r'(?i)INSERT\s+INTO\s+.*\$[^\s]+',
        r'(?i)UPDATE\s+.*\bSET\b.*\$[^\s]+'
    ],
    'xss': [
        r'echo\s+\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'print\s+\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'<\?=\s*\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'innerHTML\s*=\s*\$',
        r'document\.write\s*\('
    ],
    'rce': [
        r'eval\s*\(\s*\$[^)]+\)',
        r'exec\s*\(\s*\$[^)]+\)',
        r'system\s*\(\s*\$[^)]+\)',
        r'shell_exec\s*\(\s*\$[^)]+\)',
        r'passthru\s*\(\s*\$[^)]+\)'
    ],
    'lfi': [
        r'include\s*\(\s*\$[^)]+\)',
        r'require\s*\(\s*\$[^)]+\)',
        r'include_once\s*\(\s*\$[^)]+\)',
        r'require_once\s*\(\s*\$[^)]+\)',
        r'file_get_contents\s*\(\s*\$[^)]+\)'
    ],
    'csrf': [
        r'(?i)<\s*form[^>]*>(?![^<]*csrfToken)',
        r'\$_SERVER\[([\'"])HTTP_REFERER\1\]',
        r'(?i)action\s*=\s*([\'"])[^\'"]*\?'
    ]
}

class AdvancedStaticAnalyzer(BaseAnalyzer):
    """
    Advanced static analyzer with knowledge base integration and CodeBERT preparation.
    
    Architecture Integration:
    - Uses knowledge/ patterns database
    - Prepares data for CodeBERT semantic analysis
    - Integrates with orchestrator's multi-layer approach
    """
    
    def __init__(self, **kwargs):
        """Initialize the static analyzer with configuration"""
        super().__init__(**kwargs)
        self.vulnerability_patterns = DEFAULT_PATTERNS.copy()
        logger.info(f"Advanced static analyzer initialized - Patterns: {len(self.vulnerability_patterns)}")

        # Filter patterns to only include configured vulnerability types
        if self.config.vulnerability_types:
            self.vulnerability_patterns = {
                k: v for k, v in self.vulnerability_patterns.items() 
                if k in self.config.vulnerability_types
            }
            
    def analyze_file(self, file_path: str, vulnerability_types: List[str]) -> List[Dict]:
        """
        Analyze a single file for vulnerabilities.
        
        Args:
            file_path: Path to file to analyze
            vulnerability_types: List of vulnerability types to scan for
            
        Returns:
            List of findings with vulnerability details
        """
        findings = []
        file_path = Path(file_path)

        if not file_path.exists() or not file_path.is_file():
            logger.warning(f"File not found or not accessible: {file_path}")
            return findings

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
                
            for vuln_type in vulnerability_types:
                patterns = self.vulnerability_patterns.get(vuln_type, [])
                
                if not patterns:
                    continue
                
                for pattern in patterns:
                    for i, line in enumerate(lines, 1):
                        try:
                            if re.search(pattern, line, re.IGNORECASE):
                                context = {
                                    'before': '\n'.join(lines[max(0, i-3):i-1]),
                                    'line': line.strip(),
                                    'after': '\n'.join(lines[i:min(len(lines), i+2)])
                                }
                                
                                findings.append({
                                    'type': vuln_type,
                                    'pattern': pattern,
                                    'line_number': i,
                                    'confidence': 85,
                                    'severity': 'high',
                                    'code_snippet': line.strip(),
                                    'context': context,
                                    'file': str(file_path)
                                })
                        except re.error as e:
                            logger.warning(f"Invalid regex pattern {pattern}: {e}")
                            continue
            
            return findings
                            
        except Exception as e:
            logger.error(f"Error analyzing file {file_path}: {e}")
            return findings
            
    def scan_for_vulnerability_patterns(self, repo_path: Path, vuln_types: List[str]) -> Dict[str, List[Dict]]:
        """Scan repository for vulnerability patterns"""
        findings = {}
        
        for vuln_type in vuln_types:
            findings[vuln_type] = []
            
            try:
                for root, _, files in os.walk(repo_path):
                    for file in files:
                        if file.endswith('.php'):
                            file_path = Path(root) / file
                            file_findings = self.analyze_file(str(file_path), [vuln_type])
                            findings[vuln_type].extend(file_findings)
                            
            except Exception as e:
                logger.error(f"Error scanning for {vuln_type}: {e}")
                continue
                
        return findings

from rich.console import Console
from rich.progress import (
    Progress, 
    SpinnerColumn, 
    TextColumn, 
    BarColumn, 
    TaskProgressColumn,
    MofNCompleteColumn
)
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax

logger = logging.getLogger(__name__)

# Default vulnerability patterns
DEFAULT_PATTERNS = {
    'sqli': [
        r'mysqli?_query\s*\(\s*[^,]*\$[^,]+\)',
        r'(?i)\$[^\s]+\s*=\s*mysql_escape_string\s*\(',
        r'(?i)SELECT\s+.*\$[^\s]+.*\bFROM\b',
        r'(?i)INSERT\s+INTO\s+.*\$[^\s]+',
        r'(?i)UPDATE\s+.*\bSET\b.*\$[^\s]+'
    ],
    'xss': [
        r'echo\s+\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'print\s+\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'<\?=\s*\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\]',
        r'innerHTML\s*=\s*\$',
        r'document\.write\s*\('
    ],
    'rce': [
        r'eval\s*\(\s*\$[^)]+\)',
        r'exec\s*\(\s*\$[^)]+\)',
        r'system\s*\(\s*\$[^)]+\)',
        r'shell_exec\s*\(\s*\$[^)]+\)',
        r'passthru\s*\(\s*\$[^)]+\)'
    ],
    'lfi': [
        r'include\s*\(\s*\$[^)]+\)',
        r'require\s*\(\s*\$[^)]+\)',
        r'include_once\s*\(\s*\$[^)]+\)',
        r'require_once\s*\(\s*\$[^)]+\)',
        r'file_get_contents\s*\(\s*\$[^)]+\)'
    ],
    'csrf': [
        r'(?i)<\s*form[^>]*>(?![^<]*csrfToken)',
        r'\$_SERVER\([\'"]HTTP_REFERER\1\]',
        r'(?i)action\s*=\s*([\'"])[^\'"]*(\?[^\'"]*)\\1'
    ]
}

@dataclass
class StaticAnalysisConfig:
    """Configuration for static analysis"""
    enable_semgrep: bool = True
    enable_custom_patterns: bool = True
    confidence_threshold: int = 60
    max_files_per_scan: int = 1000
    file_size_limit_mb: int = 5

@dataclass
class PatternMatch:
    """Structured pattern matching result"""
    pattern_id: str
    pattern_type: str
    matched_text: str
    confidence: int
    context_before: str
    context_after: str
    rule_source: str  # 'knowledge_base', 'semgrep', 'custom'

class AdvancedStaticAnalyzer:
    """
    Advanced static analyzer with knowledge base integration and CodeBERT preparation.
    
    Architecture Integration:
    - Uses knowledge/ patterns database
    - Prepares data for CodeBERT semantic analysis
    - Integrates with orchestrator's multi-layer approach
    """
    
    DEFAULT_PATTERNS = {
        'sqli': [
            r'mysql_query\s*\(',
            r'mysqli_query\s*\(',
            r'\$\w+->query\s*\(',
            r'\$\w+->prepare\s*\('
        ],
        'xss': [
            r'echo\s+\$\w+',
            r'print\s+\$\w+',
            r'<\?=\s*\$\w+',
            r'\$\w+\s*\?>'
        ],
        'rce': [
            r'eval\s*\(',
            r'exec\s*\(',
            r'system\s*\(',
            r'shell_exec\s*\(',
            r'passthru\s*\(',
            r'`.*`'
        ],
        'lfi': [
            r'include\s*\(',
            r'require\s*\(',
            r'include_once\s*\(',
            r'require_once\s*\(',
            r'file_get_contents\s*\(',
            r'fopen\s*\(',
        ],
        'csrf': [
            r'\$_POST',
            r'\$_GET',
            r'\$_REQUEST'
        ]
    }
    
    def __init__(self, knowledge_base_path: str = "knowledge"):
        """
        Initialize advanced static analyzer with knowledge base integration.
        
        Args:
            knowledge_base_path: Path to knowledge base directory
        """
        self.console = Console()
        self.knowledge_base_path = Path(knowledge_base_path)
        
        # Load vulnerability patterns from knowledge base
        self.vulnerability_patterns = self._load_vulnerability_patterns()
        self.custom_patterns = self._load_custom_patterns()
        
        # Initialize Semgrep if available
        self.semgrep_enabled = self._initialize_semgrep()
        
        logger.info(f"Advanced static analyzer initialized - Patterns: {len(self.vulnerability_patterns)}")

    def analyze_file(self, file_path: str, vulnerability_types: List[str]) -> List[Dict]:
        """
        Analyze a single file for vulnerabilities.
        
        Args:
            file_path: Path to file to analyze
            vulnerability_types: Types of vulnerabilities to look for
            
        Returns:
            List of findings with vulnerability details
        """
        findings = []
        file_path = Path(file_path)

        if not file_path.exists() or not file_path.is_file():
            logger.warning(f"File not found or not accessible: {file_path}")
            return findings

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\\n')
                
            # Only use default patterns for now
            for vuln_type in vulnerability_types:
                patterns = DEFAULT_PATTERNS.get(vuln_type, [])
                
                if not patterns:
                    continue
                
                for pattern in patterns:
                    for i, line in enumerate(lines, 1):
                        try:
                            if re.search(pattern, line, re.IGNORECASE):
                                findings.append({
                                    'type': vuln_type,
                                    'category': 'security',
                                    'severity': 'high',
                                    'confidence': 80,
                                    'line': i,
                                    'code_snippet': line.strip(),
                                    'context': {
                                        'file': str(file_path),
                                        'pattern': pattern,
                                        'matched': line.strip(),
                                        'before': lines[max(0, i-3):i-1],
                                        'after': lines[i:min(len(lines), i+2)]
                                    }
                                })
                        except re.error:
                            logger.warning(f"Invalid regex pattern: {pattern}")
                            continue
            
            return findings
                            
        except Exception as e:
            logger.error(f"Error analyzing file {file_path}: {e}")
            return findings

    def scan_for_vulnerability_patterns(self, repo_path: str, vulnerability_types: List[str] = None) -> Dict[str, List[Dict]]:
        """
        Comprehensive static analysis for multiple vulnerability types.
        
        Args:
            repo_path: Path to repository to scan
            vulnerability_types: Specific vulnerabilities to scan for (None = all)
            
        Returns:
            Dictionary of findings by vulnerability type
        """
        repo_path = Path(repo_path)
        
        self.console.print(Panel.fit(
            f"[bold blue]Static Analysis Target:[/bold blue] {repo_path.name}\n"
            f"[bold blue]Vulnerability Types:[/bold blue] {', '.join(vulnerability_types) if vulnerability_types else 'All'}",
            title="🔍 Advanced Static Analysis",
            border_style="blue"
        ))
        
        if vulnerability_types is None:
            vulnerability_types = list(self.vulnerability_patterns.keys())
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                MofNCompleteColumn(),
                console=self.console,
                expand=True
            ) as progress:
                
                # Phase 1: File Discovery and Preparation
                task_prep = progress.add_task("[blue]Phase 1: Preparation...", total=3)
                analysis_context = self._prepare_analysis_context(repo_path, vulnerability_types, progress, task_prep)
                
                # Phase 2: Multi-Method Scanning
                task_scan = progress.add_task("[green]Phase 2: Pattern scanning...", total=len(vulnerability_types) + 2)
                scan_results = self._perform_multi_method_scanning(analysis_context, progress, task_scan)
                
                # Phase 3: Results Correlation
                task_correlation = progress.add_task("[yellow]Phase 3: Correlation...", total=2)
                correlated_results = self._correlate_scan_results(scan_results, progress, task_correlation)
                
            self._display_scan_summary(correlated_results)
            return correlated_results
            
        except Exception as e:
            logger.error(f"Static analysis failed: {str(e)}")
            raise StaticAnalysisError(f"Static analysis failed: {str(e)}")

    def _prepare_analysis_context(self, repo_path: Path, vulnerability_types: List[str],
                                progress: Progress, task_id: int) -> Dict[str, Any]:
        """Prepare analysis context including file discovery and pattern selection."""
        progress.update(task_id, description="[blue]Discovering PHP files...")
        
        php_files = self._discover_php_files(repo_path)
        selected_patterns = self._select_relevant_patterns(vulnerability_types)
        
        progress.advance(task_id)
        progress.update(task_id, description="[blue]Analyzing codebase structure...")
        
        codebase_metrics = self._analyze_codebase_structure(php_files)
        
        progress.advance(task_id)
        progress.update(task_id, description="[blue]Preparing CodeBERT context...")
        
        # Prepare data for CodeBERT integration
        codebert_preparation = self._prepare_for_codebert_analysis(php_files, selected_patterns)
        
        progress.advance(task_id)
        
        return {
            'repo_path': repo_path,
            'php_files': php_files,
            'vulnerability_types': vulnerability_types,
            'selected_patterns': selected_patterns,
            'codebase_metrics': codebase_metrics,
            'codebert_context': codebert_preparation
        }

    def _perform_multi_method_scanning(self, context: Dict[str, Any], 
                                     progress: Progress, task_id: int) -> Dict[str, List[PatternMatch]]:
        """Perform scanning using multiple methods."""
        scan_results = defaultdict(list)
        
        # Method 1: Knowledge Base Pattern Matching
        progress.update(task_id, description="[green]Knowledge base patterns...")
        kb_results = self._scan_with_knowledge_base(context)
        for vuln_type, findings in kb_results.items():
            scan_results[vuln_type].extend(findings)
        
        progress.advance(task_id)
        
        # Method 2: Semgrep Scanning (if available)
        if self.semgrep_enabled:
            progress.update(task_id, description="[green]Semgrep analysis...")
            semgrep_results = self._scan_with_semgrep(context)
            for vuln_type, findings in semgrep_results.items():
                scan_results[vuln_type].extend(findings)
            progress.advance(task_id)
        else:
            progress.advance(task_id)  # Skip if Semgrep not available
        
        # Method 3: Custom Pattern Matching
        progress.update(task_id, description="[green]Custom patterns...")
        custom_results = self._scan_with_custom_patterns(context)
        for vuln_type, findings in custom_results.items():
            scan_results[vuln_type].extend(findings)
        
        progress.advance(task_id)
        
        # Additional vulnerability-specific scans
        for vuln_type in context['vulnerability_types']:
            progress.update(task_id, description=f"[green]Scanning {vuln_type}...")
            specific_results = self._scan_specific_vulnerability(vuln_type, context)
            scan_results[vuln_type].extend(specific_results)
            progress.advance(task_id)
        
        return scan_results

    def _scan_with_knowledge_base(self, context: Dict[str, Any]) -> Dict[str, List[PatternMatch]]:
        """Scan using patterns from knowledge base."""
        results = defaultdict(list)
        
        for vuln_type in context['vulnerability_types']:
            if vuln_type in self.vulnerability_patterns:
                patterns = self.vulnerability_patterns[vuln_type]
                
                for file_path in context['php_files'][:100]:  # Limit for performance
                    try:
                        file_matches = self._scan_file_with_patterns(file_path, patterns, 'knowledge_base')
                        results[vuln_type].extend(file_matches)
                    except Exception as e:
                        logger.warning(f"Knowledge base scan failed for {file_path}: {e}")
        
        return results

    def _scan_with_semgrep(self, context: Dict[str, Any]) -> Dict[str, List[PatternMatch]]:
        """Scan using Semgrep rules."""
        results = defaultdict(list)
        
        try:
            # This would integrate with actual Semgrep execution
            # For now, return empty results as placeholder
            logger.info("Semgrep scanning would be executed here")
            return results
            
        except Exception as e:
            logger.warning(f"Semgrep scanning failed: {e}")
            return results

    def _scan_with_custom_patterns(self, context: Dict[str, Any]) -> Dict[str, List[PatternMatch]]:
        """Scan using custom patterns."""
        results = defaultdict(list)
        
        for file_path in context['php_files'][:100]:  # Limit for performance
            try:
                for pattern_id, pattern in self.custom_patterns.items():
                    matches = self._scan_file_for_pattern(file_path, pattern, 'custom')
                    if matches:
                        vuln_type = pattern.get('category', 'unknown')
                        results[vuln_type].extend(matches)
            except Exception as e:
                logger.warning(f"Custom pattern scan failed for {file_path}: {e}")
        
        return results

    def _scan_specific_vulnerability(self, vuln_type: str, context: Dict[str, Any]) -> List[PatternMatch]:
        """Perform vulnerability-specific scanning logic."""
        specific_matches = []
        
        # Vulnerability-specific scanning logic
        if vuln_type == 'sql_injection':
            specific_matches.extend(self._scan_sql_injection_patterns(context))
        elif vuln_type == 'xss':
            specific_matches.extend(self._scan_xss_patterns(context))
        elif vuln_type == 'rce':
            specific_matches.extend(self._scan_rce_patterns(context))
        
        return specific_matches

    def _scan_sql_injection_patterns(self, context: Dict[str, Any]) -> List[PatternMatch]:
        """Specialized SQL injection pattern scanning."""
        matches = []
        sql_patterns = [
            # Database function patterns
            (r'mysql_query\s*\([^)]*\$\w+', 'sql_function_unsafe', 85),
            (r'mysqli_query\s*\([^)]*\$\w+', 'sql_function_unsafe', 85),
            (r'->query\s*\([^)]*\$\w+', 'orm_unsafe_query', 80),
            
            # Concatenation patterns
            (r'\$sql\s*=\s*"[^"]*"\s*\.\s*\$\w+', 'string_concat_unsafe', 75),
            (r'\.=\s*\$\w+', 'append_unsafe', 70),
            
            # Direct variable usage
            (r'SELECT.*\$\w+', 'direct_variable_usage', 80),
            (r'INSERT.*\$\w+', 'direct_variable_usage', 80),
        ]
        
        for file_path in context['php_files'][:50]:
            matches.extend(self._scan_file_with_regex_patterns(file_path, sql_patterns, 'sql_injection'))
        
        return matches

    def _scan_xss_patterns(self, context: Dict[str, Any]) -> List[PatternMatch]:
        """Specialized XSS pattern scanning."""
        matches = []
        xss_patterns = [
            # Output without escaping
            (r'echo\s*\$\w+', 'direct_output', 80),
            (r'print\s*\$\w+', 'direct_output', 80),
            (r'<\?=\s*\$\w+', 'short_echo', 85),
            
            # Superglobal direct usage
            (r'\$_GET\[[^]]+\]', 'superglobal_direct', 75),
            (r'\$_POST\[[^]]+\]', 'superglobal_direct', 75),
        ]
        
        for file_path in context['php_files'][:50]:
            matches.extend(self._scan_file_with_regex_patterns(file_path, xss_patterns, 'xss'))
        
        return matches

    def _scan_rce_patterns(self, context: Dict[str, Any]) -> List[PatternMatch]:
        """Specialized RCE pattern scanning."""
        matches = []
        rce_patterns = [
            # Command execution functions
            (r'system\s*\([^)]*\$\w+', 'system_command', 90),
            (r'exec\s*\([^)]*\$\w+', 'exec_command', 90),
            (r'shell_exec\s*\([^)]*\$\w+', 'shell_exec', 90),
            (r'passthru\s*\([^)]*\$\w+', 'passthru', 90),
        ]
        
        for file_path in context['php_files'][:50]:
            matches.extend(self._scan_file_with_regex_patterns(file_path, rce_patterns, 'rce'))
        
        return matches

    def _scan_file_with_regex_patterns(self, file_path: Path, patterns: List[tuple], vuln_type: str) -> List[PatternMatch]:
        """Scan a file with regex patterns."""
        matches = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                for pattern, pattern_id, confidence in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        match = PatternMatch(
                            pattern_id=pattern_id,
                            pattern_type=vuln_type,
                            matched_text=line.strip()[:100],
                            confidence=confidence,
                            context_before=lines[max(0, line_num-2):line_num-1][0] if line_num > 1 else "",
                            context_after=lines[line_num:min(len(lines), line_num+1)][0] if line_num < len(lines) else "",
                            rule_source='regex_pattern'
                        )
                        matches.append(match)
                        
        except Exception as e:
            logger.warning(f"Failed to scan {file_path}: {e}")
        
        return matches

    def _scan_file_with_patterns(self, file_path: Path, patterns: Dict, source: str) -> List[PatternMatch]:
        """Scan a file with pattern dictionary."""
        matches = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for pattern_id, pattern_data in patterns.items():
                pattern = pattern_data.get('pattern')
                confidence = pattern_data.get('confidence', 70)
                
                if pattern:
                    for line_num, line in enumerate(lines, 1):
                        if re.search(pattern, line, re.IGNORECASE):
                            match = PatternMatch(
                                pattern_id=pattern_id,
                                pattern_type=pattern_data.get('category', 'unknown'),
                                matched_text=line.strip()[:100],
                                confidence=confidence,
                                context_before=lines[max(0, line_num-2):line_num-1][0] if line_num > 1 else "",
                                context_after=lines[line_num:min(len(lines), line_num+1)][0] if line_num < len(lines) else "",
                                rule_source=source
                            )
                            matches.append(match)
                            
        except Exception as e:
            logger.warning(f"Pattern scanning failed for {file_path}: {e}")
        
        return matches

    def _scan_file_for_pattern(self, file_path: Path, pattern: Dict, source: str) -> List[PatternMatch]:
        """Scan a single file for a specific pattern."""
        return self._scan_file_with_patterns(file_path, {pattern['id']: pattern}, source)

    def _correlate_scan_results(self, scan_results: Dict[str, List[PatternMatch]],
                              progress: Progress, task_id: int) -> Dict[str, List[Dict]]:
        """Correlate and deduplicate scan results."""
        progress.update(task_id, description="[yellow]Deduplicating findings...")
        
        correlated = defaultdict(list)
        
        for vuln_type, matches in scan_results.items():
            # Remove duplicates based on file, line, and pattern
            seen_locations = set()
            unique_matches = []
            
            for match in matches:
                location_key = (match.matched_text, match.pattern_id)
                if location_key not in seen_locations:
                    seen_locations.add(location_key)
                    unique_matches.append(match)
            
            # Convert to dictionary format for compatibility
            for match in unique_matches:
                correlated[vuln_type].append({
                    'type': match.pattern_type.upper(),
                    'severity': self._map_confidence_to_severity(match.confidence),
                    'confidence': match.confidence,
                    'file': str(match.file_path) if hasattr(match, 'file_path') else 'unknown',
                    'line': match.line_number if hasattr(match, 'line_number') else 0,
                    'code_snippet': match.matched_text,
                    'pattern_id': match.pattern_id,
                    'rule_source': match.rule_source
                })
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Finalizing results...")
        
        progress.advance(task_id)
        return correlated

    def _map_confidence_to_severity(self, confidence: int) -> str:
        """Map confidence score to severity level."""
        if confidence >= 80:
            return 'Critical'
        elif confidence >= 70:
            return 'High'
        elif confidence >= 60:
            return 'Medium'
        else:
            return 'Low'

    def _load_vulnerability_patterns(self) -> Dict[str, Any]:
        """Load vulnerability patterns from knowledge base."""
        patterns = {}
        
        try:
            # Load from knowledge base files
            pattern_files = [
                'php_vulnerability_db.py',
                'sqli_patterns.py', 
                'xss_patterns.py'
            ]
            
            for pattern_file in pattern_files:
                file_path = self.knowledge_base_path / pattern_file
                if file_path.exists():
                    # In real implementation, this would import/load the patterns
                    logger.info(f"Would load patterns from {pattern_file}")
                    # patterns.update(loaded_patterns)
            
            # Fallback patterns if knowledge base is missing
            if not patterns:
                patterns = self._get_fallback_patterns()
                
        except Exception as e:
            logger.warning(f"Failed to load knowledge base patterns: {e}")
            patterns = self._get_fallback_patterns()
        
        return patterns

    def _load_custom_patterns(self) -> Dict[str, Any]:
        """Load custom patterns for extended detection."""
        # This would load user-defined or extended patterns
        return {}

    def _get_fallback_patterns(self) -> Dict[str, Any]:
        """Provide fallback patterns when knowledge base is unavailable."""
        return {
            'sql_injection': {
                'basic_sqli': {
                    'pattern': r'mysql_query\s*\([^)]*\$\w+',
                    'category': 'sql_injection',
                    'confidence': 80,
                    'description': 'Basic SQL injection pattern'
                }
            },
            'xss': {
                'basic_xss': {
                    'pattern': r'echo\s*\$\w+',
                    'category': 'xss', 
                    'confidence': 75,
                    'description': 'Basic XSS pattern'
                }
            }
        }

    def _discover_php_files(self, repo_path: Path, max_files: int = 1000) -> List[Path]:
        """Discover PHP files in repository."""
        php_files = []
        
        try:
            for root, dirs, files in os.walk(repo_path):
                # Skip common directories
                if any(skip in root for skip in ['.git', 'vendor', 'node_modules']):
                    continue
                    
                for file in files:
                    if file.endswith('.php'):
                        php_files.append(Path(root) / file)
                        
                        if len(php_files) >= max_files:
                            logger.info(f"Reached file limit of {max_files}")
                            return php_files
                            
        except Exception as e:
            logger.error(f"File discovery failed: {e}")
            
        return php_files

    def _select_relevant_patterns(self, vulnerability_types: List[str]) -> Dict[str, Any]:
        """Select patterns relevant to the requested vulnerability types."""
        relevant_patterns = {}
        
        for vuln_type in vulnerability_types:
            if vuln_type in self.vulnerability_patterns:
                relevant_patterns[vuln_type] = self.vulnerability_patterns[vuln_type]
        
        return relevant_patterns

    def _analyze_codebase_structure(self, php_files: List[Path]) -> Dict[str, Any]:
        """Analyze codebase structure for context."""
        return {
            'total_files': len(php_files),
            'average_file_size': self._calculate_average_file_size(php_files),
            'framework_indicators': self._detect_framework_indicators(php_files)
        }

    def _prepare_for_codebert_analysis(self, php_files: List[Path], patterns: Dict) -> Dict[str, Any]:
        """Prepare data for CodeBERT semantic analysis."""
        # This method would prepare code snippets and context for CodeBERT
        # For now, return basic preparation info
        return {
            'files_for_analysis': len(php_files[:50]),  # Limit for performance
            'patterns_to_validate': sum(len(p) for p in patterns.values()),
            'preparation_status': 'ready'
        }

    def _calculate_average_file_size(self, files: List[Path]) -> float:
        """Calculate average file size."""
        if not files:
            return 0.0
        
        total_size = sum(f.stat().st_size for f in files[:100] if f.exists())
        return total_size / min(len(files), 100)

    def _detect_framework_indicators(self, files: List[Path]) -> List[str]:
        """Detect framework indicators from file structure."""
        indicators = []
        file_names = [f.name for f in files]
        
        if 'artisan' in file_names:
            indicators.append('laravel')
        if 'wp-config.php' in file_names:
            indicators.append('wordpress')
        if 'symfony.lock' in file_names:
            indicators.append('symfony')
            
        return indicators

    def _initialize_semgrep(self) -> bool:
        """Initialize Semgrep capability."""
        try:
            # Check if Semgrep is available
            import semgrep
            return True
        except ImportError:
            logger.warning("Semgrep not available, using regex patterns only")
            return False

    def _display_scan_summary(self, results: Dict[str, List[Dict]]):
        """Display scan summary in rich format."""
        total_findings = sum(len(findings) for findings in results.values())
        
        table = Table(title="📊 Static Analysis Summary", show_header=True, header_style="bold green")
        table.add_column("Vulnerability Type", style="cyan")
        table.add_column("Findings", style="white")
        table.add_column("Max Severity", style="red")
        
        for vuln_type, findings in results.items():
            if findings:
                max_severity = max(f.get('severity', 'Low') for f in findings)
                severity_style = "[red]" if max_severity in ['High', 'Critical'] else "[yellow]"
                table.add_row(
                    vuln_type.replace('_', ' ').title(),
                    str(len(findings)),
                    f"{severity_style}{max_severity}[/{severity_style}]"
                )
        
        self.console.print(Panel.fit(
            f"Total Findings: [bold]{total_findings}[/bold]",
            title="🔍 Scan Complete",
            border_style="green"
        ))
        self.console.print(table)

class StaticAnalysisError(Exception):
    """Custom exception for static analysis errors."""
    pass

# Utility function for quick scanning
def quick_static_scan(repo_path: str, vuln_types: List[str] = None) -> Dict[str, List[Dict]]:
    """Perform quick static analysis."""
    analyzer = AdvancedStaticAnalyzer()
    return analyzer.scan_for_vulnerability_patterns(repo_path, vuln_types)

if __name__ == "__main__":
    # Test the static analyzer
    analyzer = AdvancedStaticAnalyzer()
    
    # Test with a sample repository
    test_repo = Path("/tmp/sample_repo")
    if test_repo.exists():
        results = analyzer.scan_for_vulnerability_patterns(
            test_repo, 
            ['sql_injection', 'xss']
        )
        print("Static analysis test completed!")
    else:
        print("Test repository not found, analyzer ready for use!")