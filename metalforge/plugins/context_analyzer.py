# metalforge-ai/plugins/context_analyzer.py
# Data Flow Tracking Module for METALFORGE AI
# Tracks user input through PHP code to identify second-order vulnerabilities.

import logging
import os
import re
from typing import Dict, List, Optional, Any
from pathlib import Path
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from metalforge.plugins.base_analyzer import BaseAnalyzer, AnalyzerConfig

logger = logging.getLogger(__name__)

console = Console()

class DataFlowAnalyzer(BaseAnalyzer):
    def __init__(self, **kwargs):
        """Initialize the data flow analyzer with configuration."""
        super().__init__(**kwargs)
        self.taint_patterns = {
            "input_sources": [
                r'\$_GET\[.*?\]',
                r'\$_POST\[.*?\]',
                r'\$_REQUEST\[.*?\]',
                r'\$_SERVER\["(PHP_SELF|QUERY_STRING|HTTP_.*)"\]'
            ],
            "sinks": [
                r'mysql_query\s*\(',
                r'mysqli_query\s*\(',
                r'echo\s+',
                r'print\s+',
                r'eval\s*\(',
                r'system\s*\('
            ]
        }
        logger.info("Data flow analyzer initialized")

    def analyze_data_flow(self, file_path: Path) -> List[Dict]:
        """
        Analyze data flow in a PHP file to identify vulnerabilities.

        Args:
            file_path (Path): Path to PHP file.

        Returns:
            List[Dict]: List of data flow findings.
        """
        logger.info(f"Analyzing data flow in {file_path}")
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                task = progress.add_task(f"Analyzing data flow in {file_path.name}...", total=3)

                # Step 1: Read and parse file
                progress.update(task, description="Reading file")
                content, lines = self._read_file(str(file_path))
                progress.advance(task)

                # Step 2: Track taint sources and flows
                progress.update(task, description="Tracking taint sources")
                taint_flows = self._track_taint_flows(lines, str(file_path))
                progress.advance(task)

                # Step 3: Identify vulnerable sinks
                progress.update(task, description="Identifying sinks")
                findings = self._identify_vulnerable_sinks(taint_flows, lines, str(file_path))
                progress.advance(task)

            logger.info(f"Found {len(findings)} data flow vulnerabilities in {file_path}")
            return findings
        except Exception as e:
            logger.error(f"Data flow analysis failed for {file_path}: {str(e)}")
            raise RuntimeError(f"Data flow analysis failed: {str(e)}")

    def track_user_input(self, file_path: str) -> List[Dict]:
        """
        Legacy method for backward compatibility.
        """
        return self.analyze_data_flow(Path(file_path))

    def analyze_codebase(self, repo_path: str) -> List[Dict]:
        """
        Perform data flow analysis on the entire codebase.

        Args:
            repo_path (str): Path to cloned repository.

        Returns:
            List[Dict]: List of data flow findings across the codebase.
        """
        logger.info(f"Starting data flow analysis on codebase at {repo_path}")
        try:
            findings = []
            php_files = self._get_php_files(repo_path)
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                file_task = progress.add_task("Analyzing files for data flow...", total=len(php_files))

                for file_path in php_files:
                    progress.update(file_task, description=f"Analyzing {os.path.basename(file_path)}")
                    findings.extend(self.analyze_data_flow(Path(file_path)))
                    progress.advance(file_task)

            logger.info(f"Data flow analysis found {len(findings)} issues in codebase")
            return findings
        except Exception as e:
            logger.error(f"Codebase data flow analysis failed: {str(e)}")
            raise RuntimeError(f"Codebase data flow analysis failed: {str(e)}")

    def _read_file(self, file_path: str) -> tuple:
        """
        Read and parse the content of a PHP file.

        Args:
            file_path (str): Path to PHP file.

        Returns:
            tuple: File content and list of lines.
        """
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.splitlines()
            return content, lines
        except Exception as e:
            logger.error(f"Failed to read file {file_path}: {str(e)}")
            raise

    def _track_taint_flows(self, lines: List[str], file_path: str) -> List[Dict]:
        """
        Track taint sources (user inputs) and their flows through the code.

        Args:
            lines (List[str]): Lines of code from the file.
            file_path (str): Path to PHP file.

        Returns:
            List[Dict]: List of taint flows.
        """
        try:
            taint_flows = []
            variables = {}  # Tracks variables and their taint status
            for line_num, line in enumerate(lines, 1):
                stripped_line = line.strip()
                if not stripped_line or stripped_line.startswith('//') or stripped_line.startswith('#'):
                    continue

                # Identify taint sources
                for pattern in self.taint_patterns["input_sources"]:
                    if re.search(pattern, stripped_line):
                        # Extract variable assignments
                        if '=' in stripped_line:
                            var_name = stripped_line.split('=')[0].strip().lstrip('$')
                            if var_name:
                                variables[var_name] = {
                                    "line": line_num,
                                    "source": pattern,
                                    "tainted": True
                                }
                                taint_flows.append({
                                    "variable": var_name,
                                    "line": line_num,
                                    "file": file_path,
                                    "source": pattern,
                                    "code_snippet": stripped_line[:200]
                                })

                # Track variable propagation
                for var_name, info in variables.items():
                    if f'${var_name}' in stripped_line and info["tainted"]:
                        taint_flows.append({
                            "variable": var_name,
                            "line": line_num,
                            "file": file_path,
                            "source": info["source"],
                            "code_snippet": stripped_line[:200]
                        })

            return taint_flows
        except Exception as e:
            logger.error(f"Taint tracking failed in {file_path}: {str(e)}")
            raise

    def _identify_vulnerable_sinks(self, taint_flows: List[Dict], lines: List[str], file_path: str) -> List[Dict]:
        """
        Identify vulnerable sinks where tainted data reaches dangerous functions.

        Args:
            taint_flows (List[Dict]): List of taint flows.
            lines (List[str]): Lines of code from the file.
            file_path (str): Path to PHP file.

        Returns:
            List[Dict]: List of vulnerable sink findings.
        """
        try:
            findings = []
            tainted_vars = {flow["variable"] for flow in taint_flows}
            for line_num, line in enumerate(lines, 1):
                stripped_line = line.strip()
                if not stripped_line or stripped_line.startswith('//') or stripped_line.startswith('#'):
                    continue

                for sink_pattern in self.taint_patterns["sinks"]:
                    if re.search(sink_pattern, stripped_line):
                        for var in tainted_vars:
                            if f'${var}' in stripped_line:
                                vuln_type = "SQL Injection" if "query" in sink_pattern else "XSS" if "echo" in sink_pattern or "print" in sink_pattern else "Command Injection"
                                findings.append({
                                    "type": vuln_type,
                                    "severity": "Critical" if vuln_type in ["SQL Injection", "Command Injection"] else "High",
                                    "confidence": 90,
                                    "file": file_path,
                                    "line": line_num,
                                    "code_snippet": stripped_line[:200],
                                    "sink": sink_pattern,
                                    "tainted_variable": var
                                })

            return findings
        except Exception as e:
            logger.error(f"Sink identification failed in {file_path}: {str(e)}")
            raise

    def _get_php_files(self, repo_path: str) -> List[str]:
        """
        Get list of PHP files in the repository.

        Args:
            repo_path (str): Path to repository.

        Returns:
            List[str]: List of PHP file paths.
        """
        try:
            php_files = []
            for root, _, files in os.walk(repo_path):
                for file in files:
                    if file.endswith('.php'):
                        php_files.append(os.path.join(root, file))
            logger.info(f"Found {len(php_files)} PHP files for data flow analysis")
            return php_files
        except Exception as e:
            logger.error(f"Failed to list PHP files: {str(e)}")
            raise