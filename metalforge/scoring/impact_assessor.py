"""
METALFORGE AI Impact Assessment Engine
Determines real-world business and security impact of zero-day vulnerabilities
"""

import logging
import requests
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime

from rich.console import Console

logger = logging.getLogger(__name__)

@dataclass
class BusinessImpact:
    """Business impact assessment"""
    impact_score: float  # 0.0 - 10.0
    affected_users: str  # estimate: "1K-10K", "10K-100K", "100K+"
    data_sensitivity: str  # Low, Medium, High, Critical
    system_criticality: str  # Low, Medium, High, Critical
    financial_impact: str  # Low, Medium, High, Critical
    reputation_risk: str  # Low, Medium, High, Critical
    compliance_impact: List[str]  # GDPR, HIPAA, PCI-DSS, etc.

@dataclass
class ProjectPopularity:
    """Project popularity and usage metrics"""
    github_stars: int
    github_forks: int
    download_count: int
    dependent_projects: int
    popularity_rank: str  # Low, Medium, High, Critical
    ecosystem_importance: str

class ZeroDayImpactAssessor:
    """
    Determines the real-world impact of zero-day vulnerabilities
    based on project popularity, data sensitivity, and business criticality.
    """
    
    def __init__(self):
        self.console = Console()
        self.impact_weights = self._initialize_impact_weights()
        
    def assess_business_impact(self, vulnerability: Dict, project_info: Dict) -> BusinessImpact:
        """
        Determine the real-world business impact of a zero-day vulnerability.
        
        Args:
            vulnerability: Vulnerability details
            project_info: Project popularity and usage information
            
        Returns:
            Comprehensive business impact assessment
        """
        logger.info(f"Assessing business impact for {vulnerability.get('type', 'Unknown')}")
        
        try:
            # Assess project popularity
            popularity = self._assess_project_popularity(project_info)
            
            # Assess data sensitivity
            data_sensitivity = self._assess_data_sensitivity(vulnerability, project_info)
            
            # Assess system criticality
            system_criticality = self._assess_system_criticality(vulnerability, project_info)
            
            # Calculate financial impact
            financial_impact = self._assess_financial_impact(
                vulnerability, popularity, data_sensitivity, system_criticality
            )
            
            # Assess reputation risk
            reputation_risk = self._assess_reputation_risk(
                vulnerability, popularity, data_sensitivity
            )
            
            # Identify compliance impacts
            compliance_impact = self._identify_compliance_impacts(
                vulnerability, data_sensitivity, project_info
            )
            
            # Calculate overall impact score
            impact_score = self._calculate_overall_impact_score(
                popularity, data_sensitivity, system_criticality,
                financial_impact, reputation_risk
            )
            
            # Estimate affected users
            affected_users = self._estimate_affected_users(popularity, project_info)
            
            return BusinessImpact(
                impact_score=impact_score,
                affected_users=affected_users,
                data_sensitivity=data_sensitivity,
                system_criticality=system_criticality,
                financial_impact=financial_impact,
                reputation_risk=reputation_risk,
                compliance_impact=compliance_impact
            )
            
        except Exception as e:
            logger.error(f"Business impact assessment failed: {e}")
            return self._create_default_impact()
    
    def assess_ecosystem_impact(self, vulnerability: Dict, project_info: Dict) -> Dict[str, Any]:
        """
        Assess impact on the broader software ecosystem.
        
        Args:
            vulnerability: Vulnerability details
            project_info: Project information
            
        Returns:
            Ecosystem impact analysis
        """
        logger.info("Assessing ecosystem impact")
        
        try:
            # Analyze dependency impact
            dependency_impact = self._analyze_dependency_impact(project_info)
            
            # Assess supply chain risk
            supply_chain_risk = self._assess_supply_chain_risk(vulnerability, project_info)
            
            # Calculate ecosystem reach
            ecosystem_reach = self._calculate_ecosystem_reach(project_info)
            
            return {
                'dependency_impact': dependency_impact,
                'supply_chain_risk': supply_chain_risk,
                'ecosystem_reach': ecosystem_reach,
                'cascade_potential': self._assess_cascade_potential(vulnerability, project_info),
                'mitigation_complexity': self._assess_mitigation_complexity(vulnerability)
            }
            
        except Exception as e:
            logger.error(f"Ecosystem impact assessment failed: {e}")
            return {}
    
    def _assess_project_popularity(self, project_info: Dict) -> ProjectPopularity:
        """Assess project popularity and usage metrics."""
        try:
            # Extract metrics from project info
            stars = project_info.get('github_stars', 0)
            forks = project_info.get('github_forks', 0)
            downloads = project_info.get('download_count', 0)
            dependents = project_info.get('dependent_projects', 0)
            
            # Calculate popularity rank
            popularity_rank = self._calculate_popularity_rank(stars, forks, downloads, dependents)
            
            # Assess ecosystem importance
            ecosystem_importance = self._assess_ecosystem_importance(project_info)
            
            return ProjectPopularity(
                github_stars=stars,
                github_forks=forks,
                download_count=downloads,
                dependent_projects=dependents,
                popularity_rank=popularity_rank,
                ecosystem_importance=ecosystem_importance
            )
            
        except Exception as e:
            logger.warning(f"Project popularity assessment failed: {e}")
            return ProjectPopularity(0, 0, 0, 0, 'Low', 'Low')
    
    def _assess_data_sensitivity(self, vulnerability: Dict, project_info: Dict) -> str:
        """Assess sensitivity of data that could be compromised."""
        # Check for indicators of sensitive data
        sensitive_indicators = {
            'Critical': ['password', 'credit_card', 'ssn', 'medical', 'financial'],
            'High': ['email', 'phone', 'address', 'personal', 'user_data'],
            'Medium': ['session', 'preferences', 'settings', 'logs'],
            'Low': ['cache', 'temporary', 'public', 'static']
        }
        
        code_snippet = vulnerability.get('code_snippet', '').lower()
        file_path = vulnerability.get('file', '').lower()
        
        for sensitivity_level, indicators in sensitive_indicators.items():
            if any(indicator in code_snippet or indicator in file_path 
                   for indicator in indicators):
                return sensitivity_level
        
        return 'Medium'  # Default
    
    def _assess_system_criticality(self, vulnerability: Dict, project_info: Dict) -> str:
        """Assess criticality of the affected system."""
        file_path = vulnerability.get('file', '').lower()
        vuln_type = vulnerability.get('type', '').lower()
        
        # Critical system indicators
        critical_indicators = ['admin', 'auth', 'login', 'payment', 'security']
        if any(indicator in file_path for indicator in critical_indicators):
            return 'Critical'
        
        # High criticality indicators
        high_indicators = ['user', 'database', 'api', 'controller']
        if any(indicator in file_path for indicator in high_indicators):
            return 'High'
        
        # RCE is always high criticality
        if 'rce' in vuln_type or 'command' in vuln_type:
            return 'Critical'
        
        return 'Medium'  # Default
    
    def _assess_financial_impact(self, vulnerability: Dict, popularity: ProjectPopularity,
                               data_sensitivity: str, system_criticality: str) -> str:
        """Assess potential financial impact."""
        # Base impact on popularity and criticality
        impact_factors = []
        
        if popularity.popularity_rank in ['High', 'Critical']:
            impact_factors.append('high_user_base')
        
        if data_sensitivity in ['High', 'Critical']:
            impact_factors.append('sensitive_data_exposure')
        
        if system_criticality in ['High', 'Critical']:
            impact_factors.append('critical_system_compromise')
        
        # Determine financial impact level
        if len(impact_factors) >= 3:
            return 'Critical'
        elif len(impact_factors) >= 2:
            return 'High'
        elif len(impact_factors) >= 1:
            return 'Medium'
        else:
            return 'Low'
    
    def _assess_reputation_risk(self, vulnerability: Dict, popularity: ProjectPopularity,
                              data_sensitivity: str) -> str:
        """Assess reputation risk from vulnerability disclosure."""
        # High-profile projects have higher reputation risk
        if popularity.popularity_rank == 'Critical':
            return 'Critical'
        elif popularity.popularity_rank == 'High':
            return 'High'
        
        # Data sensitivity affects reputation risk
        if data_sensitivity == 'Critical':
            return 'High'
        elif data_sensitivity == 'High':
            return 'Medium'
        
        return 'Low'
    
    def _identify_compliance_impacts(self, vulnerability: Dict, data_sensitivity: str,
                                   project_info: Dict) -> List[str]:
        """Identify potential compliance regulation impacts."""
        compliance_impacts = []
        
        # GDPR impact
        if data_sensitivity in ['High', 'Critical']:
            compliance_impacts.append('GDPR')
        
        # PCI-DSS impact
        if any(indicator in vulnerability.get('code_snippet', '').lower() 
               for indicator in ['payment', 'card', 'transaction']):
            compliance_impacts.append('PCI-DSS')
        
        # HIPAA impact
        if any(indicator in vulnerability.get('code_snippet', '').lower()
               for indicator in ['medical', 'health', 'patient']):
            compliance_impacts.append('HIPAA')
        
        # SOX impact
        if any(indicator in vulnerability.get('code_snippet', '').lower()
               for indicator in ['financial', 'audit', 'report']):
            compliance_impacts.append('SOX')
        
        return compliance_impacts
    
    def _calculate_overall_impact_score(self, popularity: ProjectPopularity,
                                      data_sensitivity: str, system_criticality: str,
                                      financial_impact: str, reputation_risk: str) -> float:
        """Calculate overall impact score (0.0 - 10.0)."""
        try:
            score = 0.0
            
            # Popularity impact
            popularity_scores = {'Low': 1, 'Medium': 3, 'High': 6, 'Critical': 8}
            score += popularity_scores.get(popularity.popularity_rank, 1) * 0.3
            
            # Data sensitivity impact
            sensitivity_scores = {'Low': 1, 'Medium': 3, 'High': 6, 'Critical': 8}
            score += sensitivity_scores.get(data_sensitivity, 3) * 0.25
            
            # System criticality impact
            criticality_scores = {'Low': 1, 'Medium': 3, 'High': 6, 'Critical': 8}
            score += criticality_scores.get(system_criticality, 3) * 0.25
            
            # Financial impact
            financial_scores = {'Low': 1, 'Medium': 3, 'High': 6, 'Critical': 8}
            score += financial_scores.get(financial_impact, 3) * 0.15
            
            # Reputation risk
            reputation_scores = {'Low': 1, 'Medium': 3, 'High': 6, 'Critical': 8}
            score += reputation_scores.get(reputation_risk, 3) * 0.05
            
            return min(10.0, score)
            
        except Exception as e:
            logger.warning(f"Impact score calculation failed: {e}")
            return 5.0
    
    def _calculate_popularity_rank(self, stars: int, forks: int, downloads: int, dependents: int) -> str:
        """Calculate popularity rank based on metrics."""
        # Weighted popularity score
        popularity_score = (
            stars * 0.4 +
            forks * 0.3 +
            (downloads / 1000) * 0.2 +
            dependents * 0.1
        )
        
        if popularity_score >= 10000:
            return 'Critical'
        elif popularity_score >= 1000:
            return 'High'
        elif popularity_score >= 100:
            return 'Medium'
        else:
            return 'Low'
    
    def _assess_ecosystem_importance(self, project_info: Dict) -> str:
        """Assess importance in the software ecosystem."""
        # Check if it's a framework or core library
        framework_indicators = ['framework', 'library', 'core', 'foundation']
        project_name = project_info.get('name', '').lower()
        
        if any(indicator in project_name for indicator in framework_indicators):
            return 'High'
        
        # Check dependency count
        dependents = project_info.get('dependent_projects', 0)
        if dependents > 1000:
            return 'High'
        elif dependents > 100:
            return 'Medium'
        else:
            return 'Low'
    
    def _estimate_affected_users(self, popularity: ProjectPopularity, project_info: Dict) -> str:
        """Estimate number of potentially affected users."""
        # Base estimate on download count and dependents
        total_reach = popularity.download_count + (popularity.dependent_projects * 100)
        
        if total_reach >= 1000000:
            return "1M+"
        elif total_reach >= 100000:
            return "100K-1M"
        elif total_reach >= 10000:
            return "10K-100K"
        elif total_reach >= 1000:
            return "1K-10K"
        else:
            return "<1K"
    
    def _analyze_dependency_impact(self, project_info: Dict) -> Dict[str, Any]:
        """Analyze impact on dependent projects."""
        return {
            'direct_dependents': project_info.get('dependent_projects', 0),
            'estimated_indirect_dependents': project_info.get('dependent_projects', 0) * 5,
            'ecosystem_reach': self._calculate_ecosystem_reach(project_info),
            'critical_dependents': self._identify_critical_dependents(project_info)
        }
    
    def _assess_supply_chain_risk(self, vulnerability: Dict, project_info: Dict) -> str:
        """Assess supply chain risk level."""
        dependents = project_info.get('dependent_projects', 0)
        vuln_severity = vulnerability.get('severity', 'Medium')
        
        if dependents > 1000 and vuln_severity in ['Critical', 'High']:
            return 'Critical'
        elif dependents > 100 and vuln_severity in ['Critical', 'High']:
            return 'High'
        elif dependents > 10:
            return 'Medium'
        else:
            return 'Low'
    
    def _calculate_ecosystem_reach(self, project_info: Dict) -> int:
        """Calculate total ecosystem reach."""
        direct = project_info.get('dependent_projects', 0)
        # Estimate indirect dependents (simplified calculation)
        indirect = direct * 3  # Average multiplier for indirect dependencies
        return direct + indirect
    
    def _assess_cascade_potential(self, vulnerability: Dict, project_info: Dict) -> str:
        """Assess potential for vulnerability to cascade through ecosystem."""
        vuln_type = vulnerability.get('type', '').lower()
        
        # RCE and SQL injection have high cascade potential
        if any(keyword in vuln_type for keyword in ['rce', 'sql', 'command']):
            return 'High'
        
        # XSS has medium cascade potential
        elif 'xss' in vuln_type:
            return 'Medium'
        
        return 'Low'
    
    def _assess_mitigation_complexity(self, vulnerability: Dict) -> str:
        """Assess complexity of mitigating the vulnerability."""
        vuln_type = vulnerability.get('type', '').lower()
        code_snippet = vulnerability.get('code_snippet', '')
        
        # Complex mitigation indicators
        if any(keyword in vuln_type for keyword in ['architectural', 'logic', 'design']):
            return 'High'
        
        # Medium complexity indicators
        if any(keyword in code_snippet.lower() for keyword in ['framework', 'core', 'system']):
            return 'Medium'
        
        return 'Low'  # Simple input validation fixes
    
    def _identify_critical_dependents(self, project_info: Dict) -> List[str]:
        """Identify critical projects that depend on this one."""
        # This would query dependency databases in production
        # For now, return mock data
        return [
            'popular-framework',
            'enterprise-cms',
            'e-commerce-platform'
        ]
    
    def _create_default_impact(self) -> BusinessImpact:
        """Create default impact assessment."""
        return BusinessImpact(
            impact_score=5.0,
            affected_users="Unknown",
            data_sensitivity="Medium",
            system_criticality="Medium",
            financial_impact="Medium",
            reputation_risk="Medium",
            compliance_impact=[]
        )
    
    def _initialize_impact_weights(self) -> Dict[str, float]:
        """Initialize impact calculation weights."""
        return {
            'popularity': 0.30,
            'data_sensitivity': 0.25,
            'system_criticality': 0.25,
            'financial_impact': 0.15,
            'reputation_risk': 0.05
        }