"""
METALFORGE AI Vulnerability Trend Forecasting
Predicts emerging vulnerability patterns and zero-day trends using historical data
"""

import logging
import json
import numpy as np
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict, Counter

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

# ML imports with fallbacks
try:
    from sklearn.linear_model import LinearRegression
    from sklearn.preprocessing import StandardScaler
    from sklearn.metrics import mean_squared_error
    import pandas as pd
    ML_FORECASTING_AVAILABLE = True
except ImportError:
    ML_FORECASTING_AVAILABLE = False

logger = logging.getLogger(__name__)

@dataclass
class VulnerabilityTrend:
    """Vulnerability trend analysis"""
    trend_id: str
    vulnerability_type: str
    trend_direction: str  # increasing, decreasing, stable, emerging
    confidence: float
    predicted_peak: Optional[datetime]
    risk_factors: List[str]
    historical_data: List[Dict]

@dataclass
class EmergingPattern:
    """Emerging vulnerability pattern prediction"""
    pattern_id: str
    pattern_description: str
    emergence_probability: float
    estimated_timeline: str
    contributing_factors: List[str]
    prevention_strategies: List[str]

class VulnerabilityTrendPredictor:
    """
    Forecasts emerging vulnerability patterns and predicts what types of
    zero-days will emerge next based on historical CVE data and trends.
    """
    
    def __init__(self, historical_data_path: Optional[str] = None):
        self.console = Console()
        self.historical_data_path = historical_data_path
        self.cve_database = {}
        self.trend_models = {}
        
        if historical_data_path:
            self._load_historical_data(historical_data_path)
        else:
            self._initialize_mock_historical_data()
    
    def predict_emerging_patterns(self, analysis_context: Dict = None) -> List[EmergingPattern]:
        """
        Forecast what types of zero-days will emerge next.
        
        Args:
            analysis_context: Current analysis context for trend adjustment
            
        Returns:
            List of predicted emerging vulnerability patterns
        """
        logger.info("Predicting emerging vulnerability patterns")
        
        try:
            emerging_patterns = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing trends...", total=4)
                
                # 1. Analyze historical trends
                progress.update(task, description="Analyzing historical trends...")
                historical_trends = self._analyze_historical_trends()
                progress.advance(task)
                
                # 2. Identify emerging technologies
                progress.update(task, description="Identifying emerging technologies...")
                tech_trends = self._identify_technology_trends()
                progress.advance(task)
                
                # 3. Predict vulnerability evolution
                progress.update(task, description="Predicting vulnerability evolution...")
                evolution_predictions = self._predict_vulnerability_evolution(historical_trends)
                progress.advance(task)
                
                # 4. Generate emerging pattern predictions
                progress.update(task, description="Generating predictions...")
                emerging_patterns = self._generate_pattern_predictions(
                    historical_trends, tech_trends, evolution_predictions
                )
                progress.advance(task)
            
            logger.info(f"Predicted {len(emerging_patterns)} emerging patterns")
            return emerging_patterns
            
        except Exception as e:
            logger.error(f"Pattern prediction failed: {e}")
            return []
    
    def analyze_vulnerability_trends(self, time_period_months: int = 24) -> List[VulnerabilityTrend]:
        """
        Analyze vulnerability trends over specified time period.
        
        Args:
            time_period_months: Time period to analyze in months
            
        Returns:
            List of vulnerability trends
        """
        logger.info(f"Analyzing vulnerability trends over {time_period_months} months")
        
        try:
            trends = []
            
            # Group vulnerabilities by type and time
            vuln_by_type = self._group_vulnerabilities_by_type_and_time(time_period_months)
            
            for vuln_type, time_series_data in vuln_by_type.items():
                trend = self._analyze_single_vulnerability_trend(vuln_type, time_series_data)
                if trend:
                    trends.append(trend)
            
            return trends
            
        except Exception as e:
            logger.error(f"Trend analysis failed: {e}")
            return []
    
    def forecast_zero_day_likelihood(self, target_technologies: List[str]) -> Dict[str, float]:
        """
        Forecast likelihood of zero-days in specific technologies.
        
        Args:
            target_technologies: Technologies to assess
            
        Returns:
            Dictionary mapping technology to zero-day likelihood
        """
        logger.info("Forecasting zero-day likelihood")
        
        try:
            likelihood_scores = {}
            
            for technology in target_technologies:
                # Analyze historical zero-day patterns for this technology
                historical_zero_days = self._get_historical_zero_days(technology)
                
                # Calculate trend-based likelihood
                trend_likelihood = self._calculate_trend_based_likelihood(
                    technology, historical_zero_days
                )
                
                # Adjust for technology maturity and popularity
                maturity_adjustment = self._assess_technology_maturity(technology)
                popularity_adjustment = self._assess_technology_popularity(technology)
                
                # Final likelihood calculation
                final_likelihood = (
                    trend_likelihood * 0.5 +
                    maturity_adjustment * 0.3 +
                    popularity_adjustment * 0.2
                )
                
                likelihood_scores[technology] = min(1.0, final_likelihood)
            
            return likelihood_scores
            
        except Exception as e:
            logger.error(f"Zero-day likelihood forecasting failed: {e}")
            return {}
    
    def _analyze_historical_trends(self) -> Dict[str, Any]:
        """Analyze historical vulnerability trends."""
        try:
            trends = {}
            
            # Group CVEs by year and type
            yearly_data = defaultdict(lambda: defaultdict(int))
            
            for cve_id, cve_data in self.cve_database.items():
                year = cve_data.get('year', 2023)
                vuln_type = cve_data.get('vulnerability_type', 'Unknown')
                yearly_data[year][vuln_type] += 1
            
            # Calculate trends for each vulnerability type
            for vuln_type in ['SQL Injection', 'XSS', 'RCE', 'Authentication Bypass']:
                type_data = []
                years = sorted(yearly_data.keys())
                
                for year in years:
                    count = yearly_data[year].get(vuln_type, 0)
                    type_data.append({'year': year, 'count': count})
                
                # Calculate trend direction
                if len(type_data) >= 2:
                    recent_avg = np.mean([d['count'] for d in type_data[-2:]])
                    older_avg = np.mean([d['count'] for d in type_data[:-2]]) if len(type_data) > 2 else 0
                    
                    if recent_avg > older_avg * 1.2:
                        trend_direction = 'increasing'
                    elif recent_avg < older_avg * 0.8:
                        trend_direction = 'decreasing'
                    else:
                        trend_direction = 'stable'
                else:
                    trend_direction = 'insufficient_data'
                
                trends[vuln_type] = {
                    'direction': trend_direction,
                    'data': type_data,
                    'recent_count': type_data[-1]['count'] if type_data else 0
                }
            
            return trends
            
        except Exception as e:
            logger.warning(f"Historical trend analysis failed: {e}")
            return {}
    
    def _identify_technology_trends(self) -> Dict[str, Any]:
        """Identify emerging technology trends that might introduce new vulnerabilities."""
        # Mock technology trend analysis
        return {
            'emerging_frameworks': [
                {'name': 'Laravel 10', 'adoption_rate': 0.3, 'vulnerability_potential': 0.6},
                {'name': 'Symfony 6', 'adoption_rate': 0.25, 'vulnerability_potential': 0.4},
                {'name': 'WordPress 6.4', 'adoption_rate': 0.8, 'vulnerability_potential': 0.7}
            ],
            'new_php_features': [
                {'feature': 'PHP 8.3 Features', 'usage_growth': 0.4, 'risk_level': 0.5},
                {'feature': 'Async PHP', 'usage_growth': 0.2, 'risk_level': 0.7}
            ],
            'integration_patterns': [
                {'pattern': 'Microservices', 'trend': 'increasing', 'vulnerability_surface': 0.8},
                {'pattern': 'API-First', 'trend': 'increasing', 'vulnerability_surface': 0.6}
            ]
        }
    
    def _predict_vulnerability_evolution(self, historical_trends: Dict) -> Dict[str, Any]:
        """Predict how vulnerabilities will evolve."""
        predictions = {}
        
        try:
            for vuln_type, trend_data in historical_trends.items():
                direction = trend_data.get('direction', 'stable')
                recent_count = trend_data.get('recent_count', 0)
                
                # Predict future evolution
                if direction == 'increasing':
                    predictions[vuln_type] = {
                        'evolution': 'complexity_increase',
                        'predicted_variants': recent_count * 1.5,
                        'timeline': '6-12 months',
                        'confidence': 0.7
                    }
                elif direction == 'decreasing':
                    predictions[vuln_type] = {
                        'evolution': 'mitigation_effectiveness',
                        'predicted_variants': recent_count * 0.7,
                        'timeline': '12-18 months',
                        'confidence': 0.6
                    }
                else:
                    predictions[vuln_type] = {
                        'evolution': 'stable_with_variants',
                        'predicted_variants': recent_count,
                        'timeline': '6-24 months',
                        'confidence': 0.5
                    }
            
            return predictions
            
        except Exception as e:
            logger.warning(f"Vulnerability evolution prediction failed: {e}")
            return {}
    
    def _generate_pattern_predictions(self, historical_trends: Dict, tech_trends: Dict,
                                    evolution_predictions: Dict) -> List[EmergingPattern]:
        """Generate specific emerging pattern predictions."""
        patterns = []
        
        try:
            # Predict based on technology trends
            for framework in tech_trends.get('emerging_frameworks', []):
                if framework['vulnerability_potential'] > 0.5:
                    pattern = EmergingPattern(
                        pattern_id=f"emerging_{framework['name'].replace(' ', '_').lower()}",
                        pattern_description=f"Zero-day vulnerabilities in {framework['name']} adoption",
                        emergence_probability=framework['vulnerability_potential'] * framework['adoption_rate'],
                        estimated_timeline="3-6 months",
                        contributing_factors=[
                            f"Rapid {framework['name']} adoption",
                            "Insufficient security review of new features",
                            "Developer learning curve"
                        ],
                        prevention_strategies=[
                            f"Enhanced {framework['name']} security training",
                            "Automated security testing for new framework features",
                            "Community security review processes"
                        ]
                    )
                    patterns.append(pattern)
            
            # Predict based on vulnerability evolution
            for vuln_type, prediction in evolution_predictions.items():
                if prediction['confidence'] > 0.6:
                    pattern = EmergingPattern(
                        pattern_id=f"evolved_{vuln_type.replace(' ', '_').lower()}",
                        pattern_description=f"Evolved {vuln_type} patterns with increased complexity",
                        emergence_probability=prediction['confidence'],
                        estimated_timeline=prediction['timeline'],
                        contributing_factors=[
                            f"Evolution of {vuln_type} attack techniques",
                            "Improved defensive measures driving attacker innovation",
                            "New exploitation vectors"
                        ],
                        prevention_strategies=[
                            f"Advanced {vuln_type} detection techniques",
                            "Proactive security research",
                            "Enhanced developer education"
                        ]
                    )
                    patterns.append(pattern)
            
            return patterns
            
        except Exception as e:
            logger.warning(f"Pattern prediction generation failed: {e}")
            return []
    
    def _group_vulnerabilities_by_type_and_time(self, months: int) -> Dict[str, List[Dict]]:
        """Group vulnerabilities by type and time for trend analysis."""
        cutoff_date = datetime.now() - timedelta(days=months * 30)
        grouped = defaultdict(list)
        
        for cve_id, cve_data in self.cve_database.items():
            cve_date = datetime.fromisoformat(cve_data.get('date', '2023-01-01'))
            
            if cve_date >= cutoff_date:
                vuln_type = cve_data.get('vulnerability_type', 'Unknown')
                grouped[vuln_type].append({
                    'cve_id': cve_id,
                    'date': cve_date,
                    'severity': cve_data.get('severity', 'Medium')
                })
        
        return dict(grouped)
    
    def _analyze_single_vulnerability_trend(self, vuln_type: str, time_series_data: List[Dict]) -> Optional[VulnerabilityTrend]:
        """Analyze trend for a single vulnerability type."""
        try:
            if len(time_series_data) < 3:  # Need minimum data points
                return None
            
            # Sort by date
            sorted_data = sorted(time_series_data, key=lambda x: x['date'])
            
            # Calculate trend direction
            recent_count = len([d for d in sorted_data[-6:]])  # Last 6 months
            older_count = len([d for d in sorted_data[:-6]]) if len(sorted_data) > 6 else 0
            
            if recent_count > older_count * 1.5:
                trend_direction = 'increasing'
                confidence = 0.8
            elif recent_count < older_count * 0.5:
                trend_direction = 'decreasing'
                confidence = 0.7
            else:
                trend_direction = 'stable'
                confidence = 0.6
            
            # Predict peak if increasing
            predicted_peak = None
            if trend_direction == 'increasing':
                predicted_peak = datetime.now() + timedelta(days=90)  # 3 months
            
            return VulnerabilityTrend(
                trend_id=f"trend_{vuln_type.replace(' ', '_').lower()}",
                vulnerability_type=vuln_type,
                trend_direction=trend_direction,
                confidence=confidence,
                predicted_peak=predicted_peak,
                risk_factors=self._identify_risk_factors(vuln_type, sorted_data),
                historical_data=sorted_data
            )
            
        except Exception as e:
            logger.warning(f"Single trend analysis failed for {vuln_type}: {e}")
            return None
    
    def _identify_risk_factors(self, vuln_type: str, historical_data: List[Dict]) -> List[str]:
        """Identify risk factors contributing to vulnerability trends."""
        risk_factors = []
        
        # Analyze severity distribution
        severities = [d.get('severity', 'Medium') for d in historical_data]
        critical_ratio = severities.count('Critical') / len(severities)
        
        if critical_ratio > 0.3:
            risk_factors.append('high_critical_vulnerability_ratio')
        
        # Analyze frequency
        if len(historical_data) > 10:
            risk_factors.append('high_discovery_frequency')
        
        # Type-specific risk factors
        if vuln_type == 'SQL Injection':
            risk_factors.extend([
                'widespread_database_usage',
                'insufficient_input_validation_education',
                'legacy_code_maintenance'
            ])
        elif vuln_type == 'XSS':
            risk_factors.extend([
                'increasing_web_application_complexity',
                'client_side_framework_adoption',
                'insufficient_output_encoding'
            ])
        elif vuln_type == 'RCE':
            risk_factors.extend([
                'microservices_architecture_adoption',
                'api_first_development',
                'container_security_gaps'
            ])
        
        return risk_factors
    
    def _get_historical_zero_days(self, technology: str) -> List[Dict]:
        """Get historical zero-day vulnerabilities for a technology."""
        zero_days = []
        
        for cve_id, cve_data in self.cve_database.items():
            if (technology.lower() in cve_data.get('affected_technology', '').lower() and
                cve_data.get('discovery_type') == 'zero_day'):
                zero_days.append(cve_data)
        
        return zero_days
    
    def _calculate_trend_based_likelihood(self, technology: str, historical_zero_days: List[Dict]) -> float:
        """Calculate zero-day likelihood based on historical trends."""
        if not historical_zero_days:
            return 0.3  # Base likelihood for technologies without history
        
        # Calculate frequency of zero-days
        recent_zero_days = [
            zd for zd in historical_zero_days 
            if datetime.fromisoformat(zd.get('date', '2020-01-01')) > 
               datetime.now() - timedelta(days=365)
        ]
        
        # Higher recent activity = higher likelihood
        likelihood = min(len(recent_zero_days) / 5.0, 1.0)  # Normalize to 0-1
        
        return likelihood
    
    def _assess_technology_maturity(self, technology: str) -> float:
        """Assess technology maturity (less mature = higher zero-day risk)."""
        maturity_indicators = {
            'php': 0.9,  # Very mature
            'laravel': 0.8,  # Mature
            'wordpress': 0.85,  # Mature but complex
            'symfony': 0.8,  # Mature
            'new_framework': 0.3  # Immature
        }
        
        # Less mature technologies have higher zero-day risk
        maturity = maturity_indicators.get(technology.lower(), 0.5)
        return 1.0 - maturity  # Invert for risk calculation
    
    def _assess_technology_popularity(self, technology: str) -> float:
        """Assess technology popularity (more popular = higher target value)."""
        popularity_indicators = {
            'php': 0.9,
            'laravel': 0.8,
            'wordpress': 0.95,
            'symfony': 0.7
        }
        
        return popularity_indicators.get(technology.lower(), 0.5)
    
    def _load_historical_data(self, data_path: str):
        """Load historical vulnerability data."""
        try:
            with open(data_path, 'r') as f:
                self.cve_database = json.load(f)
            logger.info(f"Loaded {len(self.cve_database)} historical vulnerability records")
        except Exception as e:
            logger.warning(f"Historical data loading failed: {e}")
            self._initialize_mock_historical_data()
    
    def _initialize_mock_historical_data(self):
        """Initialize mock historical data for demonstration."""
        self.cve_database = {
            'CVE-2023-0001': {
                'vulnerability_type': 'SQL Injection',
                'severity': 'Critical',
                'date': '2023-01-15',
                'affected_technology': 'PHP',
                'discovery_type': 'zero_day',
                'year': 2023
            },
            'CVE-2023-0002': {
                'vulnerability_type': 'XSS',
                'severity': 'High',
                'date': '2023-02-20',
                'affected_technology': 'Laravel',
                'discovery_type': 'reported',
                'year': 2023
            },
            'CVE-2023-0003': {
                'vulnerability_type': 'RCE',
                'severity': 'Critical',
                'date': '2023-03-10',
                'affected_technology': 'WordPress',
                'discovery_type': 'zero_day',
                'year': 2023
            },
            'CVE-2022-0001': {
                'vulnerability_type': 'SQL Injection',
                'severity': 'High',
                'date': '2022-06-15',
                'affected_technology': 'PHP',
                'discovery_type': 'reported',
                'year': 2022
            },
            'CVE-2022-0002': {
                'vulnerability_type': 'Authentication Bypass',
                'severity': 'Critical',
                'date': '2022-08-20',
                'affected_technology': 'Symfony',
                'discovery_type': 'zero_day',
                'year': 2022
            }
        }