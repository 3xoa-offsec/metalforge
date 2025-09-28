"""
METALFORGE AI Economic Impact Analyzer
Quantifies financial and business impact of zero-day vulnerabilities
"""

import logging
import json
import requests
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
import numpy as np

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.table import Table

logger = logging.getLogger(__name__)

@dataclass
class EconomicImpact:
    """Economic impact assessment for vulnerabilities"""
    vulnerability_id: str
    direct_costs: Dict[str, float]
    indirect_costs: Dict[str, float]
    opportunity_costs: Dict[str, float]
    total_economic_impact: float
    affected_market_cap: float
    industry_impact: str
    recovery_timeline: str
    insurance_implications: Dict[str, Any]

@dataclass
class MarketAnalysis:
    """Market analysis for affected technologies"""
    technology_name: str
    market_size_usd: float
    adoption_rate: float
    key_players: List[str]
    vulnerability_exposure: float
    market_risk_score: float

@dataclass
class CostBreakdown:
    """Detailed cost breakdown"""
    incident_response: float
    system_downtime: float
    data_breach_costs: float
    regulatory_fines: float
    reputation_damage: float
    legal_costs: float
    remediation_costs: float
    lost_revenue: float

class EconomicImpactAnalyzer:
    """
    Quantifies the economic impact of zero-day vulnerabilities on businesses,
    markets, and the broader economy.
    """
    
    def __init__(self):
        self.console = Console()
        self.cost_models = self._initialize_cost_models()
        self.market_data = self._initialize_market_data()
        self.industry_multipliers = self._initialize_industry_multipliers()
        
        logger.info("Economic Impact Analyzer initialized")

    def calculate_economic_impact(self, vulnerability: Dict, project_info: Dict, 
                                market_context: Dict = None) -> EconomicImpact:
        """
        Calculate comprehensive economic impact of a zero-day vulnerability.
        
        Args:
            vulnerability: Vulnerability details
            project_info: Project popularity and usage data
            market_context: Market and industry context
            
        Returns:
            Comprehensive economic impact assessment
        """
        logger.info(f"Calculating economic impact for {vulnerability.get('type', 'Unknown')}")
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing economic impact...", total=6)
                
                # Phase 1: Direct cost calculation
                progress.update(task, description="Calculating direct costs...")
                direct_costs = self._calculate_direct_costs(vulnerability, project_info)
                progress.advance(task)
                
                # Phase 2: Indirect cost assessment
                progress.update(task, description="Assessing indirect costs...")
                indirect_costs = self._calculate_indirect_costs(vulnerability, project_info)
                progress.advance(task)
                
                # Phase 3: Opportunity cost analysis
                progress.update(task, description="Analyzing opportunity costs...")
                opportunity_costs = self._calculate_opportunity_costs(vulnerability, project_info)
                progress.advance(task)
                
                # Phase 4: Market impact assessment
                progress.update(task, description="Assessing market impact...")
                market_impact = self._assess_market_impact(vulnerability, project_info, market_context)
                progress.advance(task)
                
                # Phase 5: Industry analysis
                progress.update(task, description="Analyzing industry impact...")
                industry_analysis = self._analyze_industry_impact(vulnerability, project_info)
                progress.advance(task)
                
                # Phase 6: Total impact calculation
                progress.update(task, description="Calculating total impact...")
                total_impact = self._calculate_total_economic_impact(
                    direct_costs, indirect_costs, opportunity_costs, market_impact
                )
                progress.advance(task)
            
            economic_impact = EconomicImpact(
                vulnerability_id=vulnerability.get('id', 'unknown'),
                direct_costs=direct_costs,
                indirect_costs=indirect_costs,
                opportunity_costs=opportunity_costs,
                total_economic_impact=total_impact,
                affected_market_cap=market_impact.get('affected_market_cap', 0),
                industry_impact=industry_analysis.get('impact_level', 'Medium'),
                recovery_timeline=self._estimate_recovery_timeline(vulnerability, project_info),
                insurance_implications=self._assess_insurance_implications(vulnerability, total_impact)
            )
            
            self._display_economic_summary(economic_impact)
            return economic_impact
            
        except Exception as e:
            logger.error(f"Economic impact calculation failed: {e}")
            return self._create_default_economic_impact(vulnerability)

    def analyze_market_vulnerability_exposure(self, technologies: List[str]) -> List[MarketAnalysis]:
        """
        Analyze market exposure to vulnerabilities in specific technologies.
        
        Args:
            technologies: List of technologies to analyze
            
        Returns:
            Market vulnerability exposure analysis
        """
        logger.info("Analyzing market vulnerability exposure")
        
        try:
            market_analyses = []
            
            for technology in technologies:
                # Get market data for technology
                market_data = self._get_technology_market_data(technology)
                
                # Calculate vulnerability exposure
                exposure_score = self._calculate_vulnerability_exposure(technology, market_data)
                
                # Assess market risk
                risk_score = self._calculate_market_risk_score(technology, market_data, exposure_score)
                
                analysis = MarketAnalysis(
                    technology_name=technology,
                    market_size_usd=market_data.get('market_size', 0),
                    adoption_rate=market_data.get('adoption_rate', 0),
                    key_players=market_data.get('key_players', []),
                    vulnerability_exposure=exposure_score,
                    market_risk_score=risk_score
                )
                market_analyses.append(analysis)
            
            return market_analyses
            
        except Exception as e:
            logger.error(f"Market analysis failed: {e}")
            return []

    def _calculate_direct_costs(self, vulnerability: Dict, project_info: Dict) -> Dict[str, float]:
        """Calculate direct costs of vulnerability exploitation."""
        severity = vulnerability.get('severity', 'Medium')
        project_size = project_info.get('github_stars', 0)
        
        # Base cost multipliers by severity
        severity_multipliers = {
            'Critical': 1.0,
            'High': 0.7,
            'Medium': 0.4,
            'Low': 0.2
        }
        
        base_multiplier = severity_multipliers.get(severity, 0.5)
        
        # Scale by project popularity
        popularity_factor = min(project_size / 1000, 10.0)  # Cap at 10x
        
        return {
            'incident_response': 50000 * base_multiplier * popularity_factor,
            'system_downtime': 25000 * base_multiplier * popularity_factor,
            'data_breach_costs': 100000 * base_multiplier * popularity_factor,
            'forensic_investigation': 30000 * base_multiplier,
            'immediate_patching': 15000 * base_multiplier,
            'emergency_response': 20000 * base_multiplier
        }

    def _calculate_indirect_costs(self, vulnerability: Dict, project_info: Dict) -> Dict[str, float]:
        """Calculate indirect costs of vulnerability impact."""
        severity = vulnerability.get('severity', 'Medium')
        project_size = project_info.get('github_stars', 0)
        
        severity_multipliers = {
            'Critical': 1.5,
            'High': 1.0,
            'Medium': 0.6,
            'Low': 0.3
        }
        
        base_multiplier = severity_multipliers.get(severity, 0.6)
        popularity_factor = min(project_size / 1000, 5.0)
        
        return {
            'reputation_damage': 200000 * base_multiplier * popularity_factor,
            'customer_churn': 150000 * base_multiplier * popularity_factor,
            'regulatory_fines': 500000 * base_multiplier * popularity_factor,
            'legal_costs': 100000 * base_multiplier,
            'compliance_costs': 75000 * base_multiplier,
            'audit_costs': 50000 * base_multiplier,
            'insurance_premium_increase': 25000 * base_multiplier
        }

    def _calculate_opportunity_costs(self, vulnerability: Dict, project_info: Dict) -> Dict[str, float]:
        """Calculate opportunity costs from vulnerability impact."""
        severity = vulnerability.get('severity', 'Medium')
        project_size = project_info.get('github_stars', 0)
        
        base_multiplier = {'Critical': 2.0, 'High': 1.5, 'Medium': 1.0, 'Low': 0.5}.get(severity, 1.0)
        popularity_factor = min(project_size / 1000, 3.0)
        
        return {
            'lost_development_time': 100000 * base_multiplier * popularity_factor,
            'delayed_feature_releases': 200000 * base_multiplier * popularity_factor,
            'market_share_loss': 300000 * base_multiplier * popularity_factor,
            'innovation_delay': 150000 * base_multiplier,
            'competitive_disadvantage': 250000 * base_multiplier * popularity_factor,
            'partnership_impact': 100000 * base_multiplier
        }

    def _assess_market_impact(self, vulnerability: Dict, project_info: Dict, 
                            market_context: Dict) -> Dict[str, Any]:
        """Assess broader market impact of the vulnerability."""
        vuln_type = vulnerability.get('type', '').lower()
        project_popularity = project_info.get('github_stars', 0)
        
        # Estimate affected market cap based on project usage
        if project_popularity > 10000:  # Very popular project
            affected_market_cap = 10000000000  # $10B
        elif project_popularity > 1000:  # Popular project
            affected_market_cap = 1000000000   # $1B
        elif project_popularity > 100:   # Moderate project
            affected_market_cap = 100000000    # $100M
        else:
            affected_market_cap = 10000000     # $10M
        
        return {
            'affected_market_cap': affected_market_cap,
            'market_volatility_increase': 0.15 if vuln_type in ['rce', 'sql'] else 0.05,
            'sector_confidence_impact': 'High' if project_popularity > 5000 else 'Medium',
            'supply_chain_disruption': self._assess_supply_chain_disruption(vulnerability, project_info)
        }

    def _analyze_industry_impact(self, vulnerability: Dict, project_info: Dict) -> Dict[str, Any]:
        """Analyze impact on specific industries."""
        project_name = project_info.get('name', '').lower()
        vuln_type = vulnerability.get('type', '').lower()
        
        # Industry classification
        industry = 'general'
        if any(keyword in project_name for keyword in ['ecommerce', 'shop', 'payment']):
            industry = 'ecommerce'
        elif any(keyword in project_name for keyword in ['health', 'medical', 'patient']):
            industry = 'healthcare'
        elif any(keyword in project_name for keyword in ['bank', 'finance', 'trading']):
            industry = 'financial'
        elif any(keyword in project_name for keyword in ['edu', 'school', 'university']):
            industry = 'education'
        
        # Industry-specific impact multipliers
        industry_multipliers = {
            'financial': 3.0,
            'healthcare': 2.5,
            'ecommerce': 2.0,
            'education': 1.5,
            'general': 1.0
        }
        
        impact_level = 'Critical' if industry_multipliers.get(industry, 1.0) >= 2.0 else 'High'
        
        return {
            'industry': industry,
            'impact_level': impact_level,
            'multiplier': industry_multipliers.get(industry, 1.0),
            'regulatory_exposure': self._assess_regulatory_exposure(industry, vuln_type)
        }

    def _calculate_total_economic_impact(self, direct_costs: Dict, indirect_costs: Dict,
                                       opportunity_costs: Dict, market_impact: Dict) -> float:
        """Calculate total economic impact."""
        total_direct = sum(direct_costs.values())
        total_indirect = sum(indirect_costs.values())
        total_opportunity = sum(opportunity_costs.values())
        
        # Add market impact factor
        market_factor = market_impact.get('affected_market_cap', 0) * 0.001  # 0.1% of market cap
        
        return total_direct + total_indirect + total_opportunity + market_factor

    def _estimate_recovery_timeline(self, vulnerability: Dict, project_info: Dict) -> str:
        """Estimate recovery timeline from vulnerability impact."""
        severity = vulnerability.get('severity', 'Medium')
        project_size = project_info.get('github_stars', 0)
        
        if severity == 'Critical' and project_size > 5000:
            return "6-12 months"
        elif severity in ['Critical', 'High']:
            return "3-6 months"
        elif severity == 'Medium':
            return "1-3 months"
        else:
            return "2-4 weeks"

    def _assess_insurance_implications(self, vulnerability: Dict, total_impact: float) -> Dict[str, Any]:
        """Assess cyber insurance implications."""
        return {
            'coverage_applicable': total_impact > 100000,
            'estimated_claim_amount': min(total_impact * 0.8, 10000000),  # 80% coverage, max $10M
            'premium_impact': 'Increase' if total_impact > 500000 else 'Minimal',
            'deductible_considerations': max(total_impact * 0.1, 25000)  # 10% deductible, min $25K
        }

    def _display_economic_summary(self, impact: EconomicImpact):
        """Display economic impact summary."""
        table = Table(title="💰 Economic Impact Analysis", show_header=True, header_style="bold green")
        table.add_column("Cost Category", style="cyan")
        table.add_column("Amount (USD)", style="white")
        
        # Direct costs
        for category, amount in impact.direct_costs.items():
            table.add_row(f"Direct: {category.replace('_', ' ').title()}", f"${amount:,.0f}")
        
        # Indirect costs (top 3)
        sorted_indirect = sorted(impact.indirect_costs.items(), key=lambda x: x[1], reverse=True)
        for category, amount in sorted_indirect[:3]:
            table.add_row(f"Indirect: {category.replace('_', ' ').title()}", f"${amount:,.0f}")
        
        # Total impact
        table.add_row("[bold]Total Economic Impact[/bold]", f"[bold]${impact.total_economic_impact:,.0f}[/bold]")
        
        self.console.print(table)
        
        # Additional impact info
        impact_panel = Panel.fit(
            f"[bold red]Market Impact:[/bold red] ${impact.affected_market_cap:,.0f}\n"
            f"[bold yellow]Industry Impact:[/bold yellow] {impact.industry_impact}\n"
            f"[bold blue]Recovery Timeline:[/bold blue] {impact.recovery_timeline}\n"
            f"[bold green]Insurance Coverage:[/bold green] ${impact.insurance_implications.get('estimated_claim_amount', 0):,.0f}",
            title="📊 Extended Impact Analysis",
            border_style="yellow"
        )
        self.console.print(impact_panel)

    def _initialize_cost_models(self) -> Dict[str, Any]:
        """Initialize cost calculation models."""
        return {
            'base_incident_response': 50000,
            'base_downtime_cost_per_hour': 5000,
            'base_data_breach_cost_per_record': 150,
            'base_reputation_damage': 200000,
            'regulatory_fine_multipliers': {
                'GDPR': 0.04,  # 4% of annual revenue
                'CCPA': 0.025, # 2.5% of annual revenue
                'HIPAA': 50000  # Fixed amount
            }
        }

    def _initialize_market_data(self) -> Dict[str, Any]:
        """Initialize market data for impact calculations."""
        return {
            'php_market_size': 15000000000,  # $15B PHP market
            'web_security_market': 25000000000,  # $25B web security market
            'open_source_market': 50000000000,  # $50B open source market
            'average_company_revenue': 10000000  # $10M average
        }

    def _initialize_industry_multipliers(self) -> Dict[str, float]:
        """Initialize industry-specific cost multipliers."""
        return {
            'financial': 3.0,
            'healthcare': 2.5,
            'government': 2.8,
            'ecommerce': 2.0,
            'education': 1.5,
            'technology': 1.8,
            'general': 1.0
        }

    def _get_technology_market_data(self, technology: str) -> Dict[str, Any]:
        """Get market data for specific technology."""
        # Mock market data (in production, would fetch from real sources)
        market_data = {
            'php': {
                'market_size': 15000000000,
                'adoption_rate': 0.78,
                'key_players': ['WordPress', 'Laravel', 'Symfony', 'Drupal'],
                'growth_rate': 0.05
            },
            'laravel': {
                'market_size': 2000000000,
                'adoption_rate': 0.35,
                'key_players': ['Laravel', 'Lumen', 'Nova'],
                'growth_rate': 0.15
            },
            'wordpress': {
                'market_size': 8000000000,
                'adoption_rate': 0.43,
                'key_players': ['WordPress.org', 'WordPress.com', 'WooCommerce'],
                'growth_rate': 0.08
            }
        }
        
        return market_data.get(technology.lower(), {
            'market_size': 1000000000,
            'adoption_rate': 0.1,
            'key_players': [],
            'growth_rate': 0.05
        })

    def _calculate_vulnerability_exposure(self, technology: str, market_data: Dict) -> float:
        """Calculate vulnerability exposure score for technology."""
        adoption_rate = market_data.get('adoption_rate', 0.1)
        market_size = market_data.get('market_size', 0)
        
        # Higher adoption and market size = higher exposure
        exposure_score = (adoption_rate * 0.6) + (min(market_size / 10000000000, 1.0) * 0.4)
        
        return min(exposure_score, 1.0)

    def _calculate_market_risk_score(self, technology: str, market_data: Dict, exposure_score: float) -> float:
        """Calculate overall market risk score."""
        growth_rate = market_data.get('growth_rate', 0.05)
        
        # Risk increases with growth and exposure
        risk_score = (exposure_score * 0.7) + (min(growth_rate * 10, 1.0) * 0.3)
        
        return min(risk_score, 1.0)

    def _assess_supply_chain_disruption(self, vulnerability: Dict, project_info: Dict) -> str:
        """Assess potential supply chain disruption."""
        dependents = project_info.get('dependent_projects', 0)
        severity = vulnerability.get('severity', 'Medium')
        
        if dependents > 1000 and severity == 'Critical':
            return 'Severe'
        elif dependents > 100 and severity in ['Critical', 'High']:
            return 'High'
        elif dependents > 10:
            return 'Medium'
        else:
            return 'Low'

    def _assess_regulatory_exposure(self, industry: str, vuln_type: str) -> List[str]:
        """Assess regulatory exposure by industry."""
        exposures = []
        
        if industry == 'financial':
            exposures.extend(['PCI-DSS', 'SOX', 'Basel III'])
        elif industry == 'healthcare':
            exposures.extend(['HIPAA', 'HITECH'])
        elif industry in ['ecommerce', 'general']:
            exposures.extend(['GDPR', 'CCPA'])
        
        # Add vulnerability-specific regulations
        if 'data' in vuln_type or 'sql' in vuln_type:
            exposures.append('Data Protection Laws')
        
        return list(set(exposures))

    def _create_default_economic_impact(self, vulnerability: Dict) -> EconomicImpact:
        """Create default economic impact when calculation fails."""
        return EconomicImpact(
            vulnerability_id=vulnerability.get('id', 'unknown'),
            direct_costs={'incident_response': 50000, 'downtime': 25000},
            indirect_costs={'reputation': 100000, 'compliance': 50000},
            opportunity_costs={'lost_revenue': 75000},
            total_economic_impact=300000,
            affected_market_cap=100000000,
            industry_impact='Medium',
            recovery_timeline='3-6 months',
            insurance_implications={'coverage_applicable': True}
        )