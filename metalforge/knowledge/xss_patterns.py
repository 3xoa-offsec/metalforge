# metalforge-ai/knowledge/xss_patterns.py
# XSS Attack Library for METALFORGE AI
# Stores XSS patterns and evasion techniques for PHP applications.

import logging
import re
from typing import Dict, List
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

logger = logging.getLogger(__name__)

console = Console()

class XSSKnowledgeBase:
    def __init__(self):
        """Initialize the XSS knowledge base with patterns and evasions."""
        self.patterns = {
            "html": [
                {
                    "type": "basic_script",
                    "patterns": [
                        r'<script>.*?</script>',
                        r'on\w+\s*=\s*[\'"].*?[\'"]'
                    ],
                    "description": "Basic HTML script injection",
                    "example_payloads": [
                        "<script>alert('XSS')</script>",
                        "<img src=x onerror=alert('XSS')>"
                    ]
                },
                {
                    "type": "inline_event",
                    "patterns": [
                        r'on\w+\s*=\s*[\'"].*?javascript:.*?[\'"]'
                    ],
                    "description": "Inline event handler XSS",
                    "example_payloads": [
                        "<div onclick=\"alert('XSS')\">Click me</div>",
                        "<a href=\"javascript:alert('XSS')\">Link</a>"
                    ]
                }
            ],
            "dom": [
                {
                    "type": "dom_manipulation",
                    "patterns": [
                        r'document\.write\s*\(.*?\$_GET\[.*?\].*?\)',
                        r'document\.innerHTML\s*=\s*.*?\$_(GET|POST)\[.*?\]'
                    ],
                    "description": "DOM-based XSS via direct manipulation",
                    "example_payloads": [
                        "document.write('<script>alert(\"XSS\")</script>')",
                        "document.getElementById('x').innerHTML='<img src=x onerror=alert(\"XSS\")>'"
                    ]
                }
            ],
            "stored": [
                {
                    "type": "persistent",
                    "patterns": [
                        r'echo\s+.*?\$_(GET|POST)\[.*?\].*?htmlspecialchars\s*\(\s*\)',
                        r'print\s+.*?\$_(GET|POST)\[.*?\].*?htmlentities\s*\(\s*\)'
                    ],
                    "description": "Stored XSS with insufficient sanitization",
                    "example_payloads": [
                        "<script>alert('Stored XSS')</script>",
                        "<svg onload=alert('Stored XSS')>"
                    ]
                }
            ]
        }
        self.evasion_techniques = [
            {"technique": "html_encoding", "value": "&#x3C;script&#x3E;"},
            {"technique": "url_encoding", "value": "%3Cscript%3E"},
            {"technique": "mixed_case", "value": "<ScRiPt>"},
            {"technique": "null_bytes", "value": "%00<script>"}
        ]
        logger.info("XSS knowledge base initialized")

    def get_xss_patterns(self, context: str = "html") -> List[Dict]:
        """
        Retrieve XSS patterns for the specified context.

        Args:
            context (str): Context type ('html', 'dom', 'stored').

        Returns:
            List[Dict]: List of XSS patterns.
        """
        logger.info(f"Retrieving XSS patterns for context: {context}")
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                task = progress.add_task(f"Fetching XSS patterns for {context}...", total=1)

                patterns = self.patterns.get(context.lower(), [])
                if not patterns:
                    logger.warning(f"No patterns found for context: {context}")
                progress.advance(task)

            logger.info(f"Retrieved {len(patterns)} XSS patterns for {context}")
            return patterns
        except Exception as e:
            logger.error(f"Failed to retrieve XSS patterns: {str(e)}")
            raise RuntimeError(f"XSS pattern retrieval failed: {str(e)}")

    def get_evasion_techniques(self) -> List[Dict]:
        """
        Retrieve XSS evasion techniques.

        Returns:
            List[Dict]: List of evasion techniques.
        """
        logger.info("Retrieving XSS evasion techniques")
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                task = progress.add_task("Fetching XSS evasion techniques...", total=1)
                evasions = self.evasion_techniques.copy()
                progress.advance(task)

            logger.info(f"Retrieved {len(evasions)} XSS evasion techniques")
            return evasions
        except Exception as e:
            logger.error(f"Failed to retrieve XSS evasion techniques: {str(e)}")
            raise RuntimeError(f"XSS evasion retrieval failed: {str(e)}")

    def match_xss_patterns(self, code_snippet: str, file_path: str, line_num: int, context: str = "html") -> List[Dict]:
        """
        Match XSS patterns against a code snippet.

        Args:
            code_snippet (str): Code snippet to analyze.
            file_path (str): Path to the file containing the snippet.
            line_num (int): Line number of the snippet.
            context (str): Context type ('html', 'dom', 'stored').

        Returns:
            List[Dict]: List of matched XSS findings.
        """
        logger.info(f"Matching XSS patterns in {file_path}:{line_num}")
        try:
            findings = []
            patterns = self.get_xss_patterns(context)
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                task = progress.add_task(f"Matching XSS patterns for {context}...", total=len(patterns))

                for pattern_group in patterns:
                    for pattern in pattern_group["patterns"]:
                        if re.search(pattern, code_snippet, re.IGNORECASE):
                            findings.append({
                                "type": f"XSS ({pattern_group['type']})",
                                "severity": "High",
                                "confidence": 80,
                                "file": file_path,
                                "line": line_num,
                                "code_snippet": code_snippet[:200],
                                "description": pattern_group["description"],
                                "example_payload": pattern_group["example_payloads"][0]
                            })
                    progress.advance(task)

            logger.info(f"Found {len(findings)} XSS pattern matches")
            return findings
        except Exception as e:
            logger.error(f"XSS pattern matching failed: {str(e)}")
            raise RuntimeError(f"XSS pattern matching failed: {str(e)}")

    def generate_xss_payload(self, pattern_type: str, context: str = "html") -> List[str]:
        """
        Generate XSS payloads for a specific pattern type.

        Args:
            pattern_type (str): Type of XSS pattern (e.g., 'basic_script', 'dom_manipulation').
            context (str): Context type ('html', 'dom', 'stored').

        Returns:
            List[str]: List of generated payloads.
        """
        logger.info(f"Generating XSS payloads for {pattern_type} ({context})")
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
                console=console
            ) as progress:
                task = progress.add_task(f"Generating {pattern_type} payloads...", total=1)

                patterns = self.get_xss_patterns(context)
                for pattern_group in patterns:
                    if pattern_group["type"] == pattern_type:
                        payloads = pattern_group["example_payloads"]
                        progress.advance(task)
                        logger.info(f"Generated {len(payloads)} {pattern_type} payloads")
                        return payloads

                logger.warning(f"No payloads found for {pattern_type}")
                progress.advance(task)
                return []
        except Exception as e:
            logger.error(f"XSS payload generation failed: {str(e)}")
            raise RuntimeError(f"XSS payload generation failed: {str(e)}")