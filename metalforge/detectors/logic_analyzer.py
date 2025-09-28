"""
METALFORGE AI Logic Bomb and Complex Logic Vulnerability Detector
Detects sophisticated logic vulnerabilities including time-based triggers and state-based exploits
"""

import logging
import re
import ast
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

logger = logging.getLogger(__name__)

@dataclass
class LogicVulnerability:
    """Represents a logic-based vulnerability"""
    logic_id: str
    vulnerability_type: str
    trigger_mechanism: str
    activation_conditions: List[str]
    potential_impact: str
    file_path: str
    line_number: int
    code_context: str
    complexity_score: float

@dataclass
class TimeBomb:
    """Time-based logic bomb detection"""
    bomb_id: str
    trigger_date: Optional[str]
    trigger_condition: str
    payload_action: str
    stealth_level: str

class LogicBombDetector:
    """
    Detects sophisticated logic vulnerabilities including time bombs,
    conditional triggers, and complex state-based exploits.
    """
    
    def __init__(self):
        self.console = Console()
        self.logic_patterns = self._initialize_logic_patterns()
        
    def analyze_control_flow_vulnerabilities(self, repo_path: str) -> List[LogicVulnerability]:
        """
        Detect sophisticated logic vulnerabilities.
        
        Args:
            repo_path: Path to repository
            
        Returns:
            List of detected logic vulnerabilities
        """
        logger.info("Analyzing control flow vulnerabilities")
        
        try:
            vulnerabilities = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing logic patterns...", total=4)
                
                # 1. Time-based triggers
                progress.update(task, description="Detecting time bombs...")
                time_bombs = self._detect_time_based_triggers(repo_path)
                vulnerabilities.extend(time_bombs)
                progress.advance(task)
                
                # 2. Conditional vulnerability activation
                progress.update(task, description="Analyzing conditional triggers...")
                conditional_vulns = self._detect_conditional_vulnerabilities(repo_path)
                vulnerabilities.extend(conditional_vulns)
                progress.advance(task)
                
                # 3. Complex state-based exploits
                progress.update(task, description="Checking state-based vulnerabilities...")
                state_vulns = self._detect_state_based_vulnerabilities(repo_path)
                vulnerabilities.extend(state_vulns)
                progress.advance(task)
                
                # 4. Logic flow anomalies
                progress.update(task, description="Finding logic flow anomalies...")
                flow_anomalies = self._detect_logic_flow_anomalies(repo_path)
                vulnerabilities.extend(flow_anomalies)
                progress.advance(task)
            
            logger.info(f"Detected {len(vulnerabilities)} logic vulnerabilities")
            return vulnerabilities
            
        except Exception as e:
            logger.error(f"Logic vulnerability analysis failed: {e}")
            return []
    
    def _detect_time_based_triggers(self, repo_path: str) -> List[LogicVulnerability]:
        """Detect time-based logic bombs and triggers."""
        vulnerabilities = []
        
        try:
            time_patterns = [
                (r'date\s*\([^)]*\)\s*[><=]+\s*[\'"][0-9\-]+[\'"]', 'Date-based trigger'),
                (r'time\s*\(\s*\)\s*[><=]+\s*\d+', 'Timestamp-based trigger'),
                (r'strtotime\s*\([^)]*\)\s*[><=]+', 'String time-based trigger'),
                (r'if\s*\([^)]*date[^)]*\)\s*\{[^}]*(?:delete|drop|exec)', 'Destructive time trigger')
            ]
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, trigger_type in time_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            vulnerabilities.append(LogicVulnerability(
                                logic_id=f"time_bomb_{hash(f'{php_file}{line_num}')[:8]}",
                                vulnerability_type='Time-Based Logic Bomb',
                                trigger_mechanism=trigger_type,
                                activation_conditions=[line.strip()],
                                potential_impact='System compromise at specific time',
                                file_path=str(php_file.relative_to(repo_path)),
                                line_number=line_num,
                                code_context=self._extract_context(lines, line_num),
                                complexity_score=0.8
                            ))
                            
        except Exception as e:
            logger.warning(f"Time-based trigger detection failed: {e}")
            
        return vulnerabilities
    
    def _detect_conditional_vulnerabilities(self, repo_path: str) -> List[LogicVulnerability]:
        """Detect conditional vulnerability activation patterns."""
        vulnerabilities = []
        
        try:
            conditional_patterns = [
                (r'if\s*\([^)]*\$_GET\[[\'"]debug[\'"]', 'Debug mode activation'),
                (r'if\s*\([^)]*\$_SERVER\[[\'"]HTTP_USER_AGENT[\'"].*admin', 'User-agent based trigger'),
                (r'if\s*\([^)]*\$_COOKIE\[[\'"]special[\'"]', 'Cookie-based activation'),
                (r'if\s*\([^)]*getenv\s*\([\'"]DEV[\'"]', 'Environment-based trigger')
            ]
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, condition_type in conditional_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            # Check if condition leads to dangerous operations
                            context = self._extract_context(lines, line_num, context_size=10)
                            
                            if self._has_dangerous_operations_in_context(context):
                                vulnerabilities.append(LogicVulnerability(
                                    logic_id=f"conditional_{hash(f'{php_file}{line_num}')[:8]}",
                                    vulnerability_type='Conditional Logic Vulnerability',
                                    trigger_mechanism=condition_type,
                                    activation_conditions=[line.strip()],
                                    potential_impact='Conditional system compromise',
                                    file_path=str(php_file.relative_to(repo_path)),
                                    line_number=line_num,
                                    code_context=context,
                                    complexity_score=0.7
                                ))
                                
        except Exception as e:
            logger.warning(f"Conditional vulnerability detection failed: {e}")
            
        return vulnerabilities
    
    def _detect_state_based_vulnerabilities(self, repo_path: str) -> List[LogicVulnerability]:
        """Detect complex state-based exploits."""
        vulnerabilities = []
        
        try:
            # Look for complex state management patterns
            state_patterns = [
                (r'\$_SESSION\[[^]]+\]\s*=.*?\$_GET', 'Session state manipulation'),
                (r'static\s+\$\w+.*?=.*?\$_POST', 'Static variable state control'),
                (r'global\s+\$\w+.*?=.*?\$_REQUEST', 'Global state manipulation'),
                (r'file_put_contents\s*\([^)]*\$_GET', 'File state manipulation')
            ]
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, state_type in state_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            vulnerabilities.append(LogicVulnerability(
                                logic_id=f"state_{hash(f'{php_file}{line_num}')[:8]}",
                                vulnerability_type='State-Based Logic Vulnerability',
                                trigger_mechanism=state_type,
                                activation_conditions=[line.strip()],
                                potential_impact='Application state compromise',
                                file_path=str(php_file.relative_to(repo_path)),
                                line_number=line_num,
                                code_context=self._extract_context(lines, line_num),
                                complexity_score=0.75
                            ))
                            
        except Exception as e:
            logger.warning(f"State-based vulnerability detection failed: {e}")
            
        return vulnerabilities
    
    def _detect_logic_flow_anomalies(self, repo_path: str) -> List[LogicVulnerability]:
        """Detect anomalies in logic flow that might indicate vulnerabilities."""
        vulnerabilities = []
        
        try:
            # Look for unusual control flow patterns
            flow_patterns = [
                (r'goto\s+\w+', 'Goto statement usage'),
                (r'eval\s*\([^)]*if[^)]*\)', 'Dynamic conditional evaluation'),
                (r'create_function\s*\([^)]*if[^)]*\)', 'Dynamic function with conditions'),
                (r'call_user_func\s*\([^)]*\$_GET', 'Dynamic function calls with user input')
            ]
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, flow_type in flow_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            vulnerabilities.append(LogicVulnerability(
                                logic_id=f"flow_{hash(f'{php_file}{line_num}')[:8]}",
                                vulnerability_type='Logic Flow Anomaly',
                                trigger_mechanism=flow_type,
                                activation_conditions=[line.strip()],
                                potential_impact='Unpredictable application behavior',
                                file_path=str(php_file.relative_to(repo_path)),
                                line_number=line_num,
                                code_context=self._extract_context(lines, line_num),
                                complexity_score=0.6
                            ))
                            
        except Exception as e:
            logger.warning(f"Logic flow anomaly detection failed: {e}")
            
        return vulnerabilities
    
    def _extract_context(self, lines: List[str], line_num: int, context_size: int = 5) -> str:
        """Extract code context around a line."""
        start = max(0, line_num - context_size - 1)
        end = min(len(lines), line_num + context_size)
        
        context_lines = lines[start:end]
        return '\n'.join(context_lines)
    
    def _has_dangerous_operations_in_context(self, context: str) -> bool:
        """Check if context contains dangerous operations."""
        dangerous_operations = [
            'exec', 'system', 'shell_exec', 'eval', 'unlink', 'rmdir',
            'mysql_query', 'mysqli_query', 'file_put_contents'
        ]
        
        return any(op in context.lower() for op in dangerous_operations)
    
    def _initialize_logic_patterns(self) -> Dict[str, List[str]]:
        """Initialize logic vulnerability patterns."""
        return {
            'time_bombs': [
                'date-based triggers',
                'timestamp conditions',
                'scheduled execution'
            ],
            'conditional_triggers': [
                'debug mode activation',
                'special parameter triggers',
                'environment-based conditions'
            ],
            'state_manipulation': [
                'session state control',
                'global variable manipulation',
                'file state changes'
            ]
        }