"""
METALFORGE AI Knowledge Base
Vulnerability patterns and attack signatures
"""

from .php_vulnerability_db import PHPVulnerabilityDatabase
from .sqli_patterns import SQLInjectionKnowledgeBase
from .xss_patterns import XSSKnowledgeBase

__all__ = [
    "PHPVulnerabilityDatabase",
    "SQLInjectionKnowledgeBase", 
    "XSSKnowledgeBase",
]