"""
METALFORGE AI Historical Vulnerability Correlation
Correlates current findings with historical CVE patterns to identify vulnerability families
"""

import logging
import json
import requests
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from collections import Counter
import re

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

logger = logging.getLogger(__name__)

@dataclass
class HistoricalCorrelation:
    """Correlation with historical vulnerability"""
    correlation_id: str
    current_pattern: str
    historical_cve: str
    similarity_score: float
    vulnerability_family: str
    risk_amplification: float
    correlation_factors: List[str]

@dataclass
class VulnerabilityFamily:
    """Group of related vulnerabilities"""
    family_id: str
    family_name: str
    common_patterns: List[str]
    historical_cves: List[str]
    evolution_trend: str
    risk_level: str

class HistoricalVulnerabilityCorrelator:
    """
    Correlates current code patterns with historical vulnerability patterns
    to identify vulnerability families and predict zero-day potential.
    """
    
    def __init__(self, cve_database_path: Optional[str] = None):
        self.console = Console()
        self.cve_database = {}
        self.vulnerability_families = {}
        
        if cve_database_path:
            self._load_cve_database(cve_database_path)
        else:
            self._initialize_mock_cve_database()
    
    def correlate_with_past_vulnerabilities(self, current_findings: List[Dict], 
                                          repo_context: Dict) -> List[HistoricalCorrelation]:
        """
        Find patterns similar to historical zero-days.
        
        Args:
            current_findings: Current vulnerability findings
            repo_context: Repository context information
            
        Returns:
            List of correlations with historical vulnerabilities
        """
        logger.info("Correlating with historical vulnerability patterns")
        
        try:
            correlations = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Correlating patterns...", total=len(current_findings))
                
                for finding in current_findings:
                    progress.update(task, description=f"Analyzing {finding.get('type', 'Unknown')}...")
                    
                    # Find similar historical patterns
                    correlations_for_finding = self._find_similar_historical_patterns(
                        finding, repo_context
                    )
                    correlations.extend(correlations_for_finding)
                    
                    progress.advance(task)
            
            logger.info(f"Found {len(correlations)} historical correlations")
            return correlations
            
        except Exception as e:
            logger.error(f"Historical correlation failed: {e}")
            return []
    
    def identify_vulnerability_families(self, findings: List[Dict]) -> List[VulnerabilityFamily]:
        """
        Identify vulnerability families in current findings.
        
        Args:
            findings: List of vulnerability findings
            
        Returns:
            List of identified vulnerability families
        """
        logger.info("Identifying vulnerability families")
        
        try:
            families = []
            
            # Group findings by similarity
            grouped_findings = self._group_similar_findings(findings)
            
            for group_id, group_findings in grouped_findings.items():
                if len(group_findings) >= 2:  # Family requires multiple instances
                    family = VulnerabilityFamily(
                        family_id=f"family_{group_id}",
                        family_name=self._generate_family_name(group_findings),
                        common_patterns=self._extract_common_patterns(group_findings),
                        historical_cves=self._find_related_cves(group_findings),
                        evolution_trend=self._analyze_evolution_trend(group_findings),
                        risk_level=self._assess_family_risk(group_findings)
                    )
                    families.append(family)
            
            logger.info(f"Identified {len(families)} vulnerability families")
            return families
            
        except Exception as e:
            logger.error(f"Vulnerability family identification failed: {e}")
            return []
    
    def _find_similar_historical_patterns(self, finding: Dict, 
                                        repo_context: Dict) -> List[HistoricalCorrelation]:
        """Find historical patterns similar to current finding."""
        correlations = []
        
        try:
            finding_type = finding.get('type', '').lower()
            code_snippet = finding.get('code_snippet', '')
            
            # Search CVE database for similar patterns
            for cve_id, cve_data in self.cve_database.items():
                if cve_data.get('vulnerability_type', '').lower() == finding_type:
                    similarity = self._calculate_pattern_similarity(
                        code_snippet, cve_data.get('pattern', '')
                    )
                    
                    if similarity > 0.6:  # Similarity threshold
                        correlation = HistoricalCorrelation(
                            correlation_id=f"corr_{hash(f'{finding}{cve_id}')[:8]}",
                            current_pattern=code_snippet,
                            historical_cve=cve_id,
                            similarity_score=similarity,
                            vulnerability_family=cve_data.get('family', 'Unknown'),
                            risk_amplification=self._calculate_risk_amplification(similarity),
                            correlation_factors=self._identify_correlation_factors(finding, cve_data)
                        )
                        correlations.append(correlation)
                        
        except Exception as e:
            logger.warning(f"Historical pattern search failed: {e}")
            
        return correlations
    
    def _calculate_pattern_similarity(self, pattern1: str, pattern2: str) -> float:
        """Calculate similarity between two code patterns."""
        try:
            # Simple similarity based on common keywords and structure
            words1 = set(re.findall(r'\w+', pattern1.lower()))
            words2 = set(re.findall(r'\w+', pattern2.lower()))
            
            if not words1 or not words2:
                return 0.0
            
            intersection = len(words1 & words2)
            union = len(words1 | words2)
            
            return intersection / union if union > 0 else 0.0
            
        except Exception as e:
            logger.warning(f"Pattern similarity calculation failed: {e}")
            return 0.0
    
    def _calculate_risk_amplification(self, similarity: float) -> float:
        """Calculate risk amplification based on historical similarity."""
        # Higher similarity with historical vulnerabilities = higher risk
        return min(similarity * 1.5, 1.0)
    
    def _identify_correlation_factors(self, finding: Dict, cve_data: Dict) -> List[str]:
        """Identify factors that correlate current finding with historical CVE."""
        factors = []
        
        # Check common factors
        if finding.get('type') == cve_data.get('vulnerability_type'):
            factors.append('same_vulnerability_type')
        
        if finding.get('severity') == cve_data.get('severity'):
            factors.append('same_severity_level')
        
        # Check for common keywords in patterns
        finding_keywords = set(re.findall(r'\w+', finding.get('code_snippet', '').lower()))
        cve_keywords = set(re.findall(r'\w+', cve_data.get('pattern', '').lower()))
        
        common_keywords = finding_keywords & cve_keywords
        if len(common_keywords) > 2:
            factors.append('common_code_patterns')
        
        return factors
    
    def _group_similar_findings(self, findings: List[Dict]) -> Dict[str, List[Dict]]:
        """Group similar findings together."""
        groups = defaultdict(list)
        
        for finding in findings:
            # Group by vulnerability type and similar patterns
            group_key = f"{finding.get('type', 'unknown')}_{hash(finding.get('code_snippet', ''))[:4]}"
            groups[group_key].append(finding)
        
        return dict(groups)
    
    def _generate_family_name(self, group_findings: List[Dict]) -> str:
        """Generate a name for a vulnerability family."""
        vuln_type = group_findings[0].get('type', 'Unknown')
        return f"{vuln_type} Family"
    
    def _extract_common_patterns(self, group_findings: List[Dict]) -> List[str]:
        """Extract common patterns from grouped findings."""
        patterns = []
        
        for finding in group_findings:
            code = finding.get('code_snippet', '')
            # Extract function calls and patterns
            functions = re.findall(r'\b\w+\s*\(', code)
            patterns.extend(functions)
        
        # Return most common patterns
        pattern_counts = Counter(patterns)
        return [pattern for pattern, count in pattern_counts.most_common(5)]
    
    def _find_related_cves(self, group_findings: List[Dict]) -> List[str]:
        """Find CVEs related to the vulnerability family."""
        related_cves = []
        
        vuln_type = group_findings[0].get('type', '').lower()
        
        for cve_id, cve_data in self.cve_database.items():
            if cve_data.get('vulnerability_type', '').lower() == vuln_type:
                related_cves.append(cve_id)
        
        return related_cves[:5]  # Limit to 5 most relevant
    
    def _analyze_evolution_trend(self, group_findings: List[Dict]) -> str:
        """Analyze evolution trend of vulnerability family."""
        # Simplified trend analysis
        if len(group_findings) > 5:
            return 'increasing'
        elif len(group_findings) > 2:
            return 'stable'
        else:
            return 'emerging'
    
    def _assess_family_risk(self, group_findings: List[Dict]) -> str:
        """Assess risk level of vulnerability family."""
        critical_count = len([f for f in group_findings if f.get('severity') == 'Critical'])
        high_count = len([f for f in group_findings if f.get('severity') == 'High'])
        
        if critical_count > 0:
            return 'Critical'
        elif high_count > 0:
            return 'High'
        else:
            return 'Medium'
    
    def _load_cve_database(self, database_path: str):
        """Load CVE database from file."""
        try:
            with open(database_path, 'r') as f:
                self.cve_database = json.load(f)
            logger.info(f"Loaded {len(self.cve_database)} CVE records")
        except Exception as e:
            logger.warning(f"CVE database loading failed: {e}")
            self._initialize_mock_cve_database()
    
    def _initialize_mock_cve_database(self):
        """Initialize mock CVE database for demonstration."""
        self.cve_database = {
            'CVE-2021-44228': {
                'vulnerability_type': 'RCE',
                'severity': 'Critical',
                'pattern': 'log4j lookup substitution',
                'family': 'Injection Family',
                'description': 'Log4j JNDI injection'
            },
            'CVE-2019-11043': {
                'vulnerability_type': 'RCE',
                'severity': 'Critical', 
                'pattern': 'php-fpm buffer underflow',
                'family': 'Buffer Overflow Family',
                'description': 'PHP-FPM remote code execution'
            },
            'CVE-2020-1472': {
                'vulnerability_type': 'Authentication Bypass',
                'severity': 'Critical',
                'pattern': 'netlogon elevation of privilege',
                'family': 'Authentication Family',
                'description': 'Zerologon authentication bypass'
            }
        }