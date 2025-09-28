"""
METALFORGE AI Code Pattern Evolution Analyzer
Tracks how code patterns evolve across commits to detect vulnerability introduction
"""

import logging
import git
import json
import git
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

logger = logging.getLogger(__name__)

@dataclass
class PatternEvolution:
    """Represents evolution of a code pattern"""
    pattern_id: str
    initial_pattern: str
    evolved_pattern: str
    commit_hash: str
    evolution_type: str  # 'safe_to_vulnerable', 'vulnerable_to_safe', 'vulnerability_drift'
    risk_score: float
    evolution_timestamp: datetime
    file_path: str
    line_changes: List[Dict]

@dataclass
class VulnerabilityRegression:
    """Represents a vulnerability regression in code"""
    regression_id: str
    vulnerability_type: str
    introduced_in_commit: str
    file_path: str
    pattern_before: str
    pattern_after: str
    risk_level: str
    detection_confidence: float

class CodePatternEvolutionAnalyzer:
    """
    Advanced analyzer that tracks code pattern evolution across git commits
    to identify when safe patterns become vulnerable due to changes.
    """
    
    def __init__(self):
        self.console = Console()
        self.vulnerability_patterns = self._load_vulnerability_patterns()
        self.safe_patterns = self._load_safe_patterns()
        
    def track_pattern_evolution(self, repo_path: str, max_commits: int = 100) -> List[PatternEvolution]:
        """
        Analyze how code patterns evolve across commits to detect vulnerability introduction.
        
        Args:
            repo_path: Path to git repository
            max_commits: Maximum commits to analyze
            
        Returns:
            List of pattern evolutions that might introduce vulnerabilities
        """
        logger.info(f"Tracking pattern evolution in {repo_path}")
        
        try:
            repo = git.Repo(repo_path)
            commits = list(repo.iter_commits(max_count=max_commits))
            
            pattern_evolutions = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing pattern evolution...", total=len(commits)-1)
                
                for i in range(len(commits) - 1):
                    current_commit = commits[i]
                    previous_commit = commits[i + 1]
                    
                    progress.update(task, description=f"Analyzing commit {current_commit.hexsha[:8]}...")
                    
                    # Analyze changes between commits
                    evolutions = self._analyze_commit_changes(
                        repo, previous_commit, current_commit, repo_path
                    )
                    pattern_evolutions.extend(evolutions)
                    
                    progress.advance(task)
            
            logger.info(f"Found {len(pattern_evolutions)} pattern evolutions")
            return pattern_evolutions
            
        except Exception as e:
            logger.error(f"Pattern evolution tracking failed: {e}")
            return []
    
    def detect_vulnerability_regressions(self, repo_path: str) -> List[VulnerabilityRegression]:
        """
        Detect when code changes introduce new vulnerabilities (regressions).
        
        Args:
            repo_path: Path to git repository
            
        Returns:
            List of detected vulnerability regressions
        """
        logger.info("Detecting vulnerability regressions")
        
        try:
            repo = git.Repo(repo_path)
            regressions = []
            
            # Analyze recent commits for regressions
            recent_commits = list(repo.iter_commits(max_count=50))
            
            for i in range(len(recent_commits) - 1):
                current = recent_commits[i]
                previous = recent_commits[i + 1]
                
                commit_regressions = self._detect_commit_regressions(
                    repo, previous, current, repo_path
                )
                regressions.extend(commit_regressions)
            
            return regressions
            
        except Exception as e:
            logger.error(f"Regression detection failed: {e}")
            return []
    
    def _analyze_commit_changes(self, repo: git.Repo, old_commit: git.Commit, 
                              new_commit: git.Commit, repo_path: str) -> List[PatternEvolution]:
        """Analyze changes between two commits for pattern evolution."""
        evolutions = []
        
        try:
            # Get diff between commits
            diff = old_commit.diff(new_commit)
            
            for diff_item in diff:
                if diff_item.a_path and diff_item.a_path.endswith('.php'):
                    evolution = self._analyze_file_evolution(
                        diff_item, old_commit, new_commit, repo_path
                    )
                    if evolution:
                        evolutions.append(evolution)
                        
        except Exception as e:
            logger.warning(f"Commit analysis failed: {e}")
            
        return evolutions
    
    def _analyze_file_evolution(self, diff_item, old_commit: git.Commit, 
                               new_commit: git.Commit, repo_path: str) -> Optional[PatternEvolution]:
        """Analyze evolution of a single file."""
        try:
            # Get old and new content
            old_content = diff_item.a_blob.data_stream.read().decode('utf-8', errors='ignore')
            new_content = diff_item.b_blob.data_stream.read().decode('utf-8', errors='ignore')
            
            # Check if pattern evolved from safe to vulnerable
            old_risk = self._assess_code_risk(old_content)
            new_risk = self._assess_code_risk(new_content)
            
            if new_risk > old_risk and new_risk > 0.7:  # Significant risk increase
                return PatternEvolution(
                    pattern_id=f"evo_{new_commit.hexsha[:8]}_{diff_item.a_path}",
                    initial_pattern=old_content[:500],
                    evolved_pattern=new_content[:500],
                    commit_hash=new_commit.hexsha,
                    evolution_type='safe_to_vulnerable',
                    risk_score=new_risk,
                    evolution_timestamp=datetime.fromtimestamp(new_commit.committed_date),
                    file_path=diff_item.a_path,
                    line_changes=self._extract_line_changes(diff_item)
                )
                
        except Exception as e:
            logger.warning(f"File evolution analysis failed: {e}")
            
        return None
    
    def _assess_code_risk(self, code: str) -> float:
        """Assess risk level of code snippet."""
        risk_score = 0.0
        
        # Check for dangerous patterns
        dangerous_patterns = [
            (r'mysql_query\s*\([^)]*\$\w+', 0.8),
            (r'echo\s*\$\w+', 0.6),
            (r'eval\s*\([^)]*\$\w+', 0.9),
            (r'system\s*\([^)]*\$\w+', 0.9),
            (r'unserialize\s*\([^)]*\$\w+', 0.7)
        ]
        
        for pattern, weight in dangerous_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                risk_score = max(risk_score, weight)
        
        return risk_score
    
    def _extract_line_changes(self, diff_item) -> List[Dict]:
        """Extract specific line changes from diff."""
        changes = []
        
        try:
            diff_text = diff_item.diff.decode('utf-8', errors='ignore')
            lines = diff_text.split('\n')
            
            for line in lines:
                if line.startswith('+') and not line.startswith('+++'):
                    changes.append({
                        'type': 'addition',
                        'content': line[1:].strip(),
                        'risk_level': self._assess_code_risk(line[1:])
                    })
                elif line.startswith('-') and not line.startswith('---'):
                    changes.append({
                        'type': 'deletion',
                        'content': line[1:].strip(),
                        'risk_level': self._assess_code_risk(line[1:])
                    })
                    
        except Exception as e:
            logger.warning(f"Line change extraction failed: {e}")
            
        return changes
    
    def _detect_commit_regressions(self, repo: git.Repo, old_commit: git.Commit,
                                  new_commit: git.Commit, repo_path: str) -> List[VulnerabilityRegression]:
        """Detect vulnerability regressions in a commit."""
        regressions = []
        
        try:
            diff = old_commit.diff(new_commit)
            
            for diff_item in diff:
                if diff_item.a_path and diff_item.a_path.endswith('.php'):
                    regression = self._check_file_regression(
                        diff_item, old_commit, new_commit
                    )
                    if regression:
                        regressions.append(regression)
                        
        except Exception as e:
            logger.warning(f"Regression detection failed: {e}")
            
        return regressions
    
    def _check_file_regression(self, diff_item, old_commit: git.Commit,
                              new_commit: git.Commit) -> Optional[VulnerabilityRegression]:
        """Check if a file change introduces a vulnerability regression."""
        try:
            new_content = diff_item.b_blob.data_stream.read().decode('utf-8', errors='ignore')
            old_content = diff_item.a_blob.data_stream.read().decode('utf-8', errors='ignore')
            
            # Check if new content has vulnerability patterns that old didn't
            new_vulns = self._find_vulnerability_patterns(new_content)
            old_vulns = self._find_vulnerability_patterns(old_content)
            
            new_vulnerability_types = set(v['type'] for v in new_vulns)
            old_vulnerability_types = set(v['type'] for v in old_vulns)
            
            introduced_vulns = new_vulnerability_types - old_vulnerability_types
            
            if introduced_vulns:
                return VulnerabilityRegression(
                    regression_id=f"reg_{new_commit.hexsha[:8]}_{diff_item.a_path}",
                    vulnerability_type=list(introduced_vulns)[0],
                    introduced_in_commit=new_commit.hexsha,
                    file_path=diff_item.a_path,
                    pattern_before=old_content[:200],
                    pattern_after=new_content[:200],
                    risk_level='High',
                    detection_confidence=0.8
                )
                
        except Exception as e:
            logger.warning(f"File regression check failed: {e}")
            
        return None
    
    def _find_vulnerability_patterns(self, code: str) -> List[Dict]:
        """Find vulnerability patterns in code."""
        patterns = []
        
        vuln_patterns = {
            'SQL Injection': [r'mysql_query\s*\([^)]*\$\w+', r'mysqli_query\s*\([^)]*\$\w+'],
            'XSS': [r'echo\s*\$\w+', r'print\s*\$\w+'],
            'RCE': [r'eval\s*\([^)]*\$\w+', r'system\s*\([^)]*\$\w+']
        }
        
        for vuln_type, pattern_list in vuln_patterns.items():
            for pattern in pattern_list:
                if re.search(pattern, code, re.IGNORECASE):
                    patterns.append({
                        'type': vuln_type,
                        'pattern': pattern,
                        'confidence': 0.8
                    })
                    
        return patterns
    
    def _load_vulnerability_patterns(self) -> Dict[str, List[str]]:
        """Load known vulnerability patterns."""
        return {
            'sql_injection': [
                r'mysql_query\s*\([^)]*\$\w+',
                r'mysqli_query\s*\([^)]*\$\w+',
                r'->query\s*\([^)]*\$\w+'
            ],
            'xss': [
                r'echo\s*\$\w+',
                r'print\s*\$\w+',
                r'<\?=\s*\$\w+'
            ],
            'rce': [
                r'eval\s*\([^)]*\$\w+',
                r'system\s*\([^)]*\$\w+',
                r'exec\s*\([^)]*\$\w+'
            ]
        }
    
    def _load_safe_patterns(self) -> Dict[str, List[str]]:
        """Load known safe patterns."""
        return {
            'safe_output': [
                r'echo\s+htmlspecialchars\s*\(',
                r'print\s+htmlentities\s*\('
            ],
            'safe_query': [
                r'prepare\s*\(',
                r'bindParam\s*\(',
                r'bindValue\s*\('
            ]
        }