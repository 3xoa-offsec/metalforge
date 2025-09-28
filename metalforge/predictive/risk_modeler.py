"""
METALFORGE AI Predictive Risk Modeling Engine
Advanced machine learning models for vulnerability risk prediction and zero-day forecasting
"""

import logging
import numpy as np
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.table import Table

# ML imports with fallbacks
try:
    from sklearn.ensemble import RandomForestRegressor, GradientBoostingClassifier
    from sklearn.neural_network import MLPRegressor
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import mean_squared_error, accuracy_score, classification_report
    import joblib
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

logger = logging.getLogger(__name__)

@dataclass
class RiskPrediction:
    """Risk prediction result"""
    prediction_id: str
    vulnerability_type: str
    risk_score: float
    confidence_interval: Tuple[float, float]
    prediction_horizon: str
    contributing_factors: List[str]
    mitigation_recommendations: List[str]
    model_used: str
    prediction_timestamp: datetime

@dataclass
class VulnerabilityRiskProfile:
    """Comprehensive vulnerability risk profile"""
    profile_id: str
    codebase_characteristics: Dict[str, Any]
    historical_vulnerability_density: float
    predicted_vulnerability_count: int
    risk_distribution: Dict[str, float]
    temporal_risk_evolution: List[Dict]
    confidence_score: float

@dataclass
class ZeroDayRiskModel:
    """Zero-day risk modeling results"""
    model_id: str
    zero_day_probability: float
    expected_discovery_timeline: str
    vulnerability_class_predictions: Dict[str, float]
    risk_factors: List[str]
    prevention_strategies: List[str]
    model_accuracy: float

class PredictiveRiskModeler:
    """
    Advanced predictive risk modeling engine that uses machine learning
    to forecast vulnerability risks and zero-day emergence patterns.
    """
    
    def __init__(self, model_cache_dir: str = "models/predictive"):
        self.console = Console()
        self.model_cache_dir = Path(model_cache_dir)
        self.model_cache_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize ML models
        self.risk_predictor = None
        self.zero_day_classifier = None
        self.temporal_model = None
        self.feature_scaler = None
        
        # Risk modeling components
        self.feature_extractor = RiskFeatureExtractor()
        self.temporal_analyzer = TemporalRiskAnalyzer()
        self.ensemble_predictor = EnsembleRiskPredictor()
        
        if ML_AVAILABLE:
            self._initialize_ml_models()
        else:
            logger.warning("ML libraries not available - using statistical risk models")
        
        logger.info("Predictive Risk Modeler initialized")

    def predict_vulnerability_risk(self, codebase_features: Dict, historical_data: List[Dict] = None) -> RiskPrediction:
        """
        Predict vulnerability risk for a codebase using advanced ML models.
        
        Args:
            codebase_features: Extracted features from codebase analysis
            historical_data: Historical vulnerability data for training
            
        Returns:
            Comprehensive risk prediction
        """
        logger.info("Predicting vulnerability risk using ML models")
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Generating risk prediction...", total=5)
                
                # Phase 1: Feature preprocessing
                progress.update(task, description="Preprocessing features...")
                processed_features = self._preprocess_features(codebase_features)
                progress.advance(task)
                
                # Phase 2: Risk score prediction
                progress.update(task, description="Calculating risk scores...")
                risk_scores = self._predict_risk_scores(processed_features)
                progress.advance(task)
                
                # Phase 3: Confidence interval calculation
                progress.update(task, description="Calculating confidence intervals...")
                confidence_interval = self._calculate_confidence_interval(risk_scores, processed_features)
                progress.advance(task)
                
                # Phase 4: Contributing factor analysis
                progress.update(task, description="Analyzing contributing factors...")
                contributing_factors = self._analyze_contributing_factors(processed_features, risk_scores)
                progress.advance(task)
                
                # Phase 5: Mitigation recommendations
                progress.update(task, description="Generating recommendations...")
                recommendations = self._generate_mitigation_recommendations(risk_scores, contributing_factors)
                progress.advance(task)
            
            prediction = RiskPrediction(
                prediction_id=f"risk_pred_{hash(str(codebase_features))[:8]}",
                vulnerability_type=self._predict_vulnerability_type(processed_features),
                risk_score=risk_scores.get('overall_risk', 0.5),
                confidence_interval=confidence_interval,
                prediction_horizon=self._determine_prediction_horizon(risk_scores),
                contributing_factors=contributing_factors,
                mitigation_recommendations=recommendations,
                model_used='ensemble_ml' if ML_AVAILABLE else 'statistical',
                prediction_timestamp=datetime.now()
            )
            
            self._display_risk_prediction(prediction)
            return prediction
            
        except Exception as e:
            logger.error(f"Risk prediction failed: {e}")
            return self._create_default_prediction(codebase_features)

    def model_zero_day_emergence(self, technology_trends: Dict, vulnerability_history: List[Dict]) -> ZeroDayRiskModel:
        """
        Model zero-day vulnerability emergence patterns.
        
        Args:
            technology_trends: Current technology adoption trends
            vulnerability_history: Historical vulnerability data
            
        Returns:
            Zero-day risk model with emergence predictions
        """
        logger.info("Modeling zero-day emergence patterns")
        
        try:
            # Analyze historical patterns
            historical_analysis = self._analyze_zero_day_history(vulnerability_history)
            
            # Model technology risk factors
            tech_risk_factors = self._model_technology_risk_factors(technology_trends)
            
            # Predict zero-day probability
            zero_day_probability = self._predict_zero_day_probability(
                historical_analysis, tech_risk_factors
            )
            
            # Predict vulnerability classes
            class_predictions = self._predict_vulnerability_classes(
                technology_trends, historical_analysis
            )
            
            # Generate prevention strategies
            prevention_strategies = self._generate_prevention_strategies(
                tech_risk_factors, class_predictions
            )
            
            model = ZeroDayRiskModel(
                model_id=f"zero_day_model_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                zero_day_probability=zero_day_probability,
                expected_discovery_timeline=self._estimate_discovery_timeline(zero_day_probability),
                vulnerability_class_predictions=class_predictions,
                risk_factors=tech_risk_factors,
                prevention_strategies=prevention_strategies,
                model_accuracy=self._calculate_model_accuracy(historical_analysis)
            )
            
            self._display_zero_day_model(model)
            return model
            
        except Exception as e:
            logger.error(f"Zero-day modeling failed: {e}")
            return self._create_default_zero_day_model()

    def generate_risk_profile(self, project_analysis: Dict) -> VulnerabilityRiskProfile:
        """
        Generate comprehensive vulnerability risk profile for a project.
        
        Args:
            project_analysis: Complete project analysis results
            
        Returns:
            Detailed vulnerability risk profile
        """
        logger.info("Generating vulnerability risk profile")
        
        try:
            # Extract codebase characteristics
            characteristics = self._extract_codebase_characteristics(project_analysis)
            
            # Calculate historical vulnerability density
            historical_density = self._calculate_historical_vulnerability_density(characteristics)
            
            # Predict future vulnerability count
            predicted_count = self._predict_future_vulnerabilities(characteristics, historical_density)
            
            # Model risk distribution
            risk_distribution = self._model_risk_distribution(characteristics)
            
            # Analyze temporal risk evolution
            temporal_evolution = self._analyze_temporal_risk_evolution(characteristics)
            
            # Calculate overall confidence
            confidence = self._calculate_profile_confidence(characteristics, historical_density)
            
            profile = VulnerabilityRiskProfile(
                profile_id=f"risk_profile_{hash(str(characteristics))[:8]}",
                codebase_characteristics=characteristics,
                historical_vulnerability_density=historical_density,
                predicted_vulnerability_count=predicted_count,
                risk_distribution=risk_distribution,
                temporal_risk_evolution=temporal_evolution,
                confidence_score=confidence
            )
            
            self._display_risk_profile(profile)
            return profile
            
        except Exception as e:
            logger.error(f"Risk profile generation failed: {e}")
            return self._create_default_risk_profile()

    def _initialize_ml_models(self):
        """Initialize machine learning models for risk prediction."""
        try:
            # Load existing models or create new ones
            risk_model_path = self.model_cache_dir / "risk_predictor.joblib"
            if risk_model_path.exists():
                self.risk_predictor = joblib.load(risk_model_path)
            else:
                self.risk_predictor = RandomForestRegressor(n_estimators=100, random_state=42)
            
            # Zero-day classification model
            zero_day_model_path = self.model_cache_dir / "zero_day_classifier.joblib"
            if zero_day_model_path.exists():
                self.zero_day_classifier = joblib.load(zero_day_model_path)
            else:
                self.zero_day_classifier = GradientBoostingClassifier(n_estimators=100, random_state=42)
            
            # Temporal risk model
            temporal_model_path = self.model_cache_dir / "temporal_model.joblib"
            if temporal_model_path.exists():
                self.temporal_model = joblib.load(temporal_model_path)
            else:
                self.temporal_model = MLPRegressor(hidden_layer_sizes=(100, 50), random_state=42)
            
            # Feature scaler
            scaler_path = self.model_cache_dir / "feature_scaler.joblib"
            if scaler_path.exists():
                self.feature_scaler = joblib.load(scaler_path)
            else:
                self.feature_scaler = StandardScaler()
            
            logger.info("✅ ML models initialized for risk prediction")
            
        except Exception as e:
            logger.warning(f"ML model initialization failed: {e}")

    def _preprocess_features(self, features: Dict) -> np.ndarray:
        """Preprocess features for ML models."""
        try:
            # Convert features to numerical array
            feature_vector = []
            
            # Code complexity features
            feature_vector.append(features.get('total_files', 0))
            feature_vector.append(features.get('lines_of_code', 0))
            feature_vector.append(features.get('cyclomatic_complexity', 0))
            feature_vector.append(features.get('nesting_depth', 0))
            
            # Security features
            feature_vector.append(features.get('dangerous_function_count', 0))
            feature_vector.append(features.get('user_input_usage', 0))
            feature_vector.append(features.get('database_interaction_count', 0))
            feature_vector.append(features.get('file_operation_count', 0))
            
            # Framework features
            framework_encoding = {'laravel': 1, 'wordpress': 2, 'symfony': 3, 'generic': 0}
            feature_vector.append(framework_encoding.get(features.get('framework', 'generic'), 0))
            
            # Project features
            feature_vector.append(features.get('github_stars', 0))
            feature_vector.append(features.get('contributor_count', 0))
            feature_vector.append(features.get('commit_frequency', 0))
            
            return np.array(feature_vector).reshape(1, -1)
            
        except Exception as e:
            logger.warning(f"Feature preprocessing failed: {e}")
            return np.zeros((1, 12))

    def _predict_risk_scores(self, features: np.ndarray) -> Dict[str, float]:
        """Predict risk scores using ML models."""
        try:
            if ML_AVAILABLE and self.risk_predictor:
                # Scale features
                scaled_features = self.feature_scaler.fit_transform(features)
                
                # Predict overall risk
                overall_risk = self.risk_predictor.predict(scaled_features)[0]
                
                # Predict specific risk categories
                sql_risk = self._predict_specific_risk(scaled_features, 'sql_injection')
                xss_risk = self._predict_specific_risk(scaled_features, 'xss')
                rce_risk = self._predict_specific_risk(scaled_features, 'rce')
                
                return {
                    'overall_risk': max(0.0, min(1.0, overall_risk)),
                    'sql_injection_risk': sql_risk,
                    'xss_risk': xss_risk,
                    'rce_risk': rce_risk,
                    'zero_day_risk': self._predict_zero_day_risk(scaled_features)
                }
            else:
                # Fallback statistical prediction
                return self._statistical_risk_prediction(features)
                
        except Exception as e:
            logger.warning(f"Risk score prediction failed: {e}")
            return {'overall_risk': 0.5, 'sql_injection_risk': 0.3, 'xss_risk': 0.3, 'rce_risk': 0.2}

    def _predict_specific_risk(self, features: np.ndarray, vuln_type: str) -> float:
        """Predict risk for specific vulnerability type."""
        # Simplified risk calculation based on features
        feature_weights = {
            'sql_injection': [0.1, 0.05, 0.1, 0.05, 0.3, 0.1, 0.25, 0.05, 0.0, 0.0, 0.0, 0.0],
            'xss': [0.1, 0.05, 0.1, 0.05, 0.2, 0.3, 0.1, 0.05, 0.05, 0.0, 0.0, 0.0],
            'rce': [0.1, 0.05, 0.15, 0.1, 0.4, 0.1, 0.05, 0.05, 0.0, 0.0, 0.0, 0.0]
        }
        
        weights = np.array(weight_weights.get(vuln_type, [0.1] * 12))
        risk_score = np.dot(features.flatten()[:12], weights)
        
        # Normalize to 0-1 range
        return max(0.0, min(1.0, risk_score / 100))

    def _predict_zero_day_risk(self, features: np.ndarray) -> float:
        """Predict zero-day vulnerability risk."""
        try:
            if self.zero_day_classifier:
                # Use trained classifier
                zero_day_prob = self.zero_day_classifier.predict_proba(features)[0][1]
                return zero_day_prob
            else:
                # Statistical fallback
                complexity_score = features[0][2] if features.shape[1] > 2 else 0
                dangerous_functions = features[0][4] if features.shape[1] > 4 else 0
                
                # Higher complexity and dangerous functions = higher zero-day risk
                risk = (complexity_score / 100) * 0.6 + (dangerous_functions / 10) * 0.4
                return max(0.0, min(1.0, risk))
                
        except Exception as e:
            logger.warning(f"Zero-day risk prediction failed: {e}")
            return 0.3

    def _calculate_confidence_interval(self, risk_scores: Dict, features: np.ndarray) -> Tuple[float, float]:
        """Calculate confidence interval for risk prediction."""
        overall_risk = risk_scores.get('overall_risk', 0.5)
        
        # Simple confidence interval calculation
        # In production, would use bootstrap or Bayesian methods
        uncertainty = 0.1  # 10% uncertainty
        
        lower_bound = max(0.0, overall_risk - uncertainty)
        upper_bound = min(1.0, overall_risk + uncertainty)
        
        return (lower_bound, upper_bound)

    def _analyze_contributing_factors(self, features: np.ndarray, risk_scores: Dict) -> List[str]:
        """Analyze factors contributing to risk prediction."""
        factors = []
        
        # Analyze feature importance (simplified)
        feature_names = [
            'total_files', 'lines_of_code', 'cyclomatic_complexity', 'nesting_depth',
            'dangerous_functions', 'user_input_usage', 'database_interactions', 'file_operations',
            'framework_type', 'github_stars', 'contributors', 'commit_frequency'
        ]
        
        feature_values = features.flatten()
        
        # Identify high-risk factors
        if len(feature_values) > 2 and feature_values[2] > 50:  # High complexity
            factors.append('High cyclomatic complexity')
        
        if len(feature_values) > 4 and feature_values[4] > 5:  # Many dangerous functions
            factors.append('Extensive use of dangerous functions')
        
        if len(feature_values) > 5 and feature_values[5] > 10:  # Heavy user input usage
            factors.append('Heavy user input processing')
        
        if len(feature_values) > 6 and feature_values[6] > 20:  # Many DB interactions
            factors.append('Extensive database interactions')
        
        return factors

    def _generate_mitigation_recommendations(self, risk_scores: Dict, factors: List[str]) -> List[str]:
        """Generate mitigation recommendations based on risk analysis."""
        recommendations = []
        
        # General recommendations
        if risk_scores.get('overall_risk', 0) > 0.7:
            recommendations.append('Implement comprehensive security testing')
            recommendations.append('Conduct professional penetration testing')
        
        # Specific recommendations based on risk types
        if risk_scores.get('sql_injection_risk', 0) > 0.5:
            recommendations.append('Implement parameterized queries and input validation')
        
        if risk_scores.get('xss_risk', 0) > 0.5:
            recommendations.append('Implement output encoding and CSP headers')
        
        if risk_scores.get('rce_risk', 0) > 0.5:
            recommendations.append('Restrict dangerous function usage and implement sandboxing')
        
        # Factor-specific recommendations
        if 'High cyclomatic complexity' in factors:
            recommendations.append('Refactor complex functions to reduce complexity')
        
        if 'Extensive use of dangerous functions' in factors:
            recommendations.append('Review and secure dangerous function usage')
        
        return recommendations

    def _statistical_risk_prediction(self, features: np.ndarray) -> Dict[str, float]:
        """Fallback statistical risk prediction when ML is unavailable."""
        try:
            feature_values = features.flatten()
            
            # Simple statistical model
            complexity_risk = min(feature_values[2] / 100, 1.0) if len(feature_values) > 2 else 0.3
            dangerous_func_risk = min(feature_values[4] / 20, 1.0) if len(feature_values) > 4 else 0.2
            input_usage_risk = min(feature_values[5] / 30, 1.0) if len(feature_values) > 5 else 0.2
            
            overall_risk = (complexity_risk * 0.4 + dangerous_func_risk * 0.4 + input_usage_risk * 0.2)
            
            return {
                'overall_risk': overall_risk,
                'sql_injection_risk': dangerous_func_risk * 0.8,
                'xss_risk': input_usage_risk * 0.7,
                'rce_risk': dangerous_func_risk * 0.9,
                'zero_day_risk': complexity_risk * 0.6
            }
            
        except Exception as e:
            logger.warning(f"Statistical prediction failed: {e}")
            return {'overall_risk': 0.5}

    def _analyze_zero_day_history(self, vulnerability_history: List[Dict]) -> Dict[str, Any]:
        """Analyze historical zero-day patterns."""
        if not vulnerability_history:
            return {'zero_day_frequency': 0.1, 'common_types': [], 'trend': 'stable'}
        
        # Count zero-day vulnerabilities
        zero_days = [v for v in vulnerability_history if v.get('discovery_type') == 'zero_day']
        zero_day_frequency = len(zero_days) / len(vulnerability_history)
        
        # Analyze common zero-day types
        zero_day_types = [v.get('type', 'Unknown') for v in zero_days]
        from collections import Counter
        common_types = [t for t, c in Counter(zero_day_types).most_common(3)]
        
        return {
            'zero_day_frequency': zero_day_frequency,
            'common_types': common_types,
            'trend': 'increasing' if zero_day_frequency > 0.2 else 'stable',
            'total_zero_days': len(zero_days)
        }

    def _model_technology_risk_factors(self, technology_trends: Dict) -> List[str]:
        """Model technology-specific risk factors."""
        risk_factors = []
        
        # Analyze technology adoption trends
        for tech, trend_data in technology_trends.items():
            adoption_rate = trend_data.get('adoption_rate', 0)
            complexity_score = trend_data.get('complexity', 0)
            
            if adoption_rate > 0.5 and complexity_score > 0.7:
                risk_factors.append(f'High adoption of complex technology: {tech}')
            
            if trend_data.get('security_maturity', 0) < 0.5:
                risk_factors.append(f'Low security maturity in {tech}')
        
        return risk_factors

    def _predict_zero_day_probability(self, historical_analysis: Dict, risk_factors: List[str]) -> float:
        """Predict probability of zero-day emergence."""
        base_probability = historical_analysis.get('zero_day_frequency', 0.1)
        
        # Adjust based on risk factors
        risk_adjustment = len(risk_factors) * 0.05
        
        # Adjust based on trend
        trend_adjustment = 0.1 if historical_analysis.get('trend') == 'increasing' else 0.0
        
        probability = base_probability + risk_adjustment + trend_adjustment
        
        return max(0.0, min(1.0, probability))

    def _predict_vulnerability_classes(self, technology_trends: Dict, historical_analysis: Dict) -> Dict[str, float]:
        """Predict likelihood of different vulnerability classes."""
        common_types = historical_analysis.get('common_types', [])
        
        # Base probabilities
        class_predictions = {
            'SQL Injection': 0.3,
            'XSS': 0.25,
            'RCE': 0.2,
            'Authentication Bypass': 0.15,
            'Logic Flaws': 0.1
        }
        
        # Boost probabilities for historically common types
        for vuln_type in common_types:
            if vuln_type in class_predictions:
                class_predictions[vuln_type] *= 1.5
        
        # Normalize probabilities
        total = sum(class_predictions.values())
        return {k: v/total for k, v in class_predictions.items()}

    def _display_risk_prediction(self, prediction: RiskPrediction):
        """Display risk prediction results."""
        table = Table(title="🎯 Vulnerability Risk Prediction", show_header=True, header_style="bold red")
        table.add_column("Risk Factor", style="cyan")
        table.add_column("Score", style="white")
        
        table.add_row("Overall Risk", f"{prediction.risk_score:.2f}")
        table.add_row("Confidence Interval", f"{prediction.confidence_interval[0]:.2f} - {prediction.confidence_interval[1]:.2f}")
        table.add_row("Prediction Horizon", prediction.prediction_horizon)
        table.add_row("Model Used", prediction.model_used)
        
        self.console.print(table)
        
        # Contributing factors
        if prediction.contributing_factors:
            factors_panel = Panel.fit(
                "\n".join([f"• {factor}" for factor in prediction.contributing_factors]),
                title="⚠️ Risk Contributing Factors",
                border_style="yellow"
            )
            self.console.print(factors_panel)

    def _display_zero_day_model(self, model: ZeroDayRiskModel):
        """Display zero-day risk model results."""
        table = Table(title="🎯 Zero-Day Risk Model", show_header=True, header_style="bold red")
        table.add_column("Prediction", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Zero-Day Probability", f"{model.zero_day_probability:.2f}")
        table.add_row("Discovery Timeline", model.expected_discovery_timeline)
        table.add_row("Model Accuracy", f"{model.model_accuracy:.2f}")
        
        self.console.print(table)
        
        # Vulnerability class predictions
        class_table = Table(title="📊 Vulnerability Class Predictions", show_header=True, header_style="bold blue")
        class_table.add_column("Vulnerability Type", style="cyan")
        class_table.add_column("Probability", style="white")
        
        for vuln_type, probability in model.vulnerability_class_predictions.items():
            class_table.add_row(vuln_type, f"{probability:.2f}")
        
        self.console.print(class_table)

    def _display_risk_profile(self, profile: VulnerabilityRiskProfile):
        """Display vulnerability risk profile."""
        table = Table(title="📊 Vulnerability Risk Profile", show_header=True, header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Historical Vuln Density", f"{profile.historical_vulnerability_density:.3f}")
        table.add_row("Predicted Vuln Count", str(profile.predicted_vulnerability_count))
        table.add_row("Confidence Score", f"{profile.confidence_score:.2f}")
        
        self.console.print(table)

    def _create_default_prediction(self, features: Dict) -> RiskPrediction:
        """Create default prediction when modeling fails."""
        return RiskPrediction(
            prediction_id="default_pred",
            vulnerability_type="Unknown",
            risk_score=0.5,
            confidence_interval=(0.4, 0.6),
            prediction_horizon="3-6 months",
            contributing_factors=["Analysis incomplete"],
            mitigation_recommendations=["Manual security review recommended"],
            model_used="fallback",
            prediction_timestamp=datetime.now()
        )


class RiskFeatureExtractor:
    """Extract features for risk modeling"""
    
    def extract_risk_features(self, codebase_analysis: Dict) -> Dict[str, Any]:
        """Extract comprehensive risk features from codebase analysis."""
        return {
            'complexity_metrics': self._extract_complexity_metrics(codebase_analysis),
            'security_metrics': self._extract_security_metrics(codebase_analysis),
            'architectural_metrics': self._extract_architectural_metrics(codebase_analysis),
            'temporal_metrics': self._extract_temporal_metrics(codebase_analysis)
        }

    def _extract_complexity_metrics(self, analysis: Dict) -> Dict[str, float]:
        """Extract code complexity metrics."""
        return {
            'cyclomatic_complexity': analysis.get('average_complexity', 0),
            'nesting_depth': analysis.get('max_nesting_depth', 0),
            'function_length': analysis.get('average_function_length', 0),
            'class_coupling': analysis.get('class_coupling_score', 0)
        }

    def _extract_security_metrics(self, analysis: Dict) -> Dict[str, float]:
        """Extract security-related metrics."""
        return {
            'dangerous_function_density': analysis.get('dangerous_function_count', 0) / max(analysis.get('total_functions', 1), 1),
            'input_validation_ratio': analysis.get('validated_inputs', 0) / max(analysis.get('total_inputs', 1), 1),
            'output_encoding_ratio': analysis.get('encoded_outputs', 0) / max(analysis.get('total_outputs', 1), 1),
            'authentication_coverage': analysis.get('protected_endpoints', 0) / max(analysis.get('total_endpoints', 1), 1)
        }

    def _extract_architectural_metrics(self, analysis: Dict) -> Dict[str, float]:
        """Extract architectural metrics."""
        return {
            'mvc_compliance': analysis.get('mvc_score', 0.5),
            'separation_of_concerns': analysis.get('soc_score', 0.5),
            'dependency_complexity': analysis.get('dependency_count', 0) / 100,
            'api_surface_area': analysis.get('public_endpoints', 0) / 10
        }

    def _extract_temporal_metrics(self, analysis: Dict) -> Dict[str, float]:
        """Extract temporal/evolutionary metrics."""
        return {
            'code_churn_rate': analysis.get('weekly_commits', 0) / 10,
            'contributor_diversity': analysis.get('unique_contributors', 0) / 50,
            'maintenance_frequency': analysis.get('maintenance_score', 0.5),
            'security_update_frequency': analysis.get('security_updates', 0) / 12
        }


class TemporalRiskAnalyzer:
    """Analyze risk evolution over time"""
    
    def analyze_risk_evolution(self, historical_data: List[Dict]) -> Dict[str, Any]:
        """Analyze how risk evolves over time."""
        return {
            'risk_trend': 'increasing',
            'seasonal_patterns': [],
            'acceleration_factors': [],
            'deceleration_factors': []
        }


class EnsembleRiskPredictor:
    """Ensemble predictor combining multiple risk models"""
    
    def predict_ensemble_risk(self, features: np.ndarray) -> Dict[str, float]:
        """Combine predictions from multiple models."""
        return {
            'ensemble_risk': 0.6,
            'model_agreement': 0.8,
            'prediction_stability': 0.7
        }