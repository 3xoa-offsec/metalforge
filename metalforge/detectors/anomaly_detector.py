"""
METALFORGE AI Advanced Anomaly Detection
Uses ML to find code that deviates from secure patterns and might contain zero-days
"""

import logging
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from collections import Counter
import re

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

# ML imports with fallbacks
try:
    from sklearn.ensemble import IsolationForest
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.preprocessing import StandardScaler
    from sklearn.cluster import DBSCAN
    import joblib
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

logger = logging.getLogger(__name__)

@dataclass
class CodeAnomaly:
    """Represents an anomalous code pattern"""
    anomaly_id: str
    file_path: str
    line_number: int
    anomaly_type: str
    anomaly_score: float
    code_snippet: str
    deviation_factors: List[str]
    risk_assessment: str
    similar_patterns: List[str]

@dataclass
class StatisticalAnomaly:
    """Statistical deviation in code metrics"""
    metric_name: str
    expected_value: float
    actual_value: float
    deviation_score: float
    files_affected: List[str]

class AdvancedAnomalyDetector:
    """
    Uses machine learning to find code that deviates from secure patterns
    and might contain zero-day vulnerabilities.
    """
    
    def __init__(self, model_path: Optional[str] = None):
        self.console = Console()
        self.model_path = model_path
        self.isolation_forest = None
        self.vectorizer = None
        self.scaler = None
        self.baseline_patterns = {}
        
        if ML_AVAILABLE:
            self._initialize_ml_models()
        else:
            logger.warning("ML libraries not available - using rule-based anomaly detection")
    
    def detect_deviations_from_norms(self, repo_path: str, baseline_repos: List[str] = None) -> List[CodeAnomaly]:
        """
        Use ML to find code that deviates from secure patterns.
        
        Args:
            repo_path: Path to repository to analyze
            baseline_repos: Optional baseline repositories for comparison
            
        Returns:
            List of detected code anomalies
        """
        logger.info("Detecting code pattern anomalies")
        
        try:
            anomalies = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing anomalies...", total=5)
                
                # 1. Extract code features
                progress.update(task, description="Extracting code features...")
                code_features = self._extract_code_features(repo_path)
                progress.advance(task)
                
                # 2. Build baseline if needed
                progress.update(task, description="Building baseline patterns...")
                if not self.baseline_patterns:
                    self.baseline_patterns = self._build_baseline_patterns(repo_path)
                progress.advance(task)
                
                # 3. Statistical anomaly detection
                progress.update(task, description="Detecting statistical anomalies...")
                statistical_anomalies = self._detect_statistical_anomalies(code_features)
                progress.advance(task)
                
                # 4. ML-based anomaly detection
                progress.update(task, description="Running ML anomaly detection...")
                if ML_AVAILABLE:
                    ml_anomalies = self._detect_ml_anomalies(code_features)
                else:
                    ml_anomalies = self._detect_rule_based_anomalies(code_features)
                progress.advance(task)
                
                # 5. Combine and rank anomalies
                progress.update(task, description="Ranking anomalies...")
                anomalies = self._combine_and_rank_anomalies(
                    statistical_anomalies, ml_anomalies, repo_path
                )
                progress.advance(task)
            
            logger.info(f"Detected {len(anomalies)} code anomalies")
            return anomalies
            
        except Exception as e:
            logger.error(f"Anomaly detection failed: {e}")
            return []
    
    def _extract_code_features(self, repo_path: str) -> Dict[str, Any]:
        """Extract features from code for anomaly detection."""
        features = {
            'files': [],
            'metrics': [],
            'patterns': [],
            'complexity_scores': []
        }
        
        try:
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Extract various code metrics
                file_features = {
                    'file_path': str(php_file.relative_to(repo_path)),
                    'line_count': len(content.split('\n')),
                    'function_count': len(re.findall(r'function\s+\w+', content)),
                    'class_count': len(re.findall(r'class\s+\w+', content)),
                    'variable_count': len(set(re.findall(r'\$\w+', content))),
                    'complexity': self._calculate_cyclomatic_complexity(content),
                    'nesting_depth': self._calculate_nesting_depth(content),
                    'dangerous_function_count': self._count_dangerous_functions(content),
                    'user_input_usage': self._count_user_input_usage(content),
                    'output_function_count': self._count_output_functions(content),
                    'file_size': len(content)
                }
                
                features['files'].append(file_features)
                features['metrics'].append([
                    file_features['line_count'],
                    file_features['function_count'],
                    file_features['complexity'],
                    file_features['dangerous_function_count']
                ])
                
        except Exception as e:
            logger.warning(f"Feature extraction failed: {e}")
            
        return features
    
    def _detect_statistical_anomalies(self, code_features: Dict) -> List[StatisticalAnomaly]:
        """Detect statistical anomalies in code metrics."""
        anomalies = []
        
        try:
            if not code_features['metrics']:
                return anomalies
            
            metrics_array = np.array(code_features['metrics'])
            
            # Calculate statistics for each metric
            metric_names = ['line_count', 'function_count', 'complexity', 'dangerous_functions']
            
            for i, metric_name in enumerate(metric_names):
                metric_values = metrics_array[:, i]
                mean_val = np.mean(metric_values)
                std_val = np.std(metric_values)
                
                # Find outliers (z-score > 2)
                z_scores = np.abs((metric_values - mean_val) / (std_val + 1e-8))
                outlier_indices = np.where(z_scores > 2)[0]
                
                if len(outlier_indices) > 0:
                    affected_files = [
                        code_features['files'][idx]['file_path'] 
                        for idx in outlier_indices
                    ]
                    
                    anomalies.append(StatisticalAnomaly(
                        metric_name=metric_name,
                        expected_value=mean_val,
                        actual_value=np.mean(metric_values[outlier_indices]),
                        deviation_score=np.mean(z_scores[outlier_indices]),
                        files_affected=affected_files
                    ))
                    
        except Exception as e:
            logger.warning(f"Statistical anomaly detection failed: {e}")
            
        return anomalies
    
    def _detect_ml_anomalies(self, code_features: Dict) -> List[CodeAnomaly]:
        """Detect anomalies using machine learning models."""
        anomalies = []
        
        try:
            if not code_features['metrics']:
                return anomalies
            
            # Prepare data for ML
            X = np.array(code_features['metrics'])
            
            # Initialize and fit Isolation Forest
            iso_forest = IsolationForest(contamination=0.1, random_state=42)
            anomaly_scores = iso_forest.fit_predict(X)
            anomaly_scores_prob = iso_forest.score_samples(X)
            
            # Find anomalous files
            for i, (score, prob) in enumerate(zip(anomaly_scores, anomaly_scores_prob)):
                if score == -1:  # Anomaly detected
                    file_info = code_features['files'][i]
                    
                    anomaly = CodeAnomaly(
                        anomaly_id=f"ml_anomaly_{hash(file_info['file_path'])[:8]}",
                        file_path=file_info['file_path'],
                        line_number=0,  # File-level anomaly
                        anomaly_type='Statistical Deviation',
                        anomaly_score=abs(prob),
                        code_snippet='',  # Would need to extract relevant snippet
                        deviation_factors=self._identify_deviation_factors(file_info),
                        risk_assessment='Medium',
                        similar_patterns=[]
                    )
                    anomalies.append(anomaly)
                    
        except Exception as e:
            logger.warning(f"ML anomaly detection failed: {e}")
            
        return anomalies
    
    def _detect_rule_based_anomalies(self, code_features: Dict) -> List[CodeAnomaly]:
        """Fallback rule-based anomaly detection when ML is unavailable."""
        anomalies = []
        
        try:
            for file_info in code_features['files']:
                # Rule-based anomaly detection
                anomaly_indicators = []
                
                # Check for unusual patterns
                if file_info['dangerous_function_count'] > 5:
                    anomaly_indicators.append('high_dangerous_function_usage')
                
                if file_info['complexity'] > 20:
                    anomaly_indicators.append('high_complexity')
                
                if file_info['nesting_depth'] > 8:
                    anomaly_indicators.append('deep_nesting')
                
                if file_info['user_input_usage'] > 10:
                    anomaly_indicators.append('excessive_user_input')
                
                if len(anomaly_indicators) >= 2:  # Multiple indicators
                    anomaly = CodeAnomaly(
                        anomaly_id=f"rule_anomaly_{hash(file_info['file_path'])[:8]}",
                        file_path=file_info['file_path'],
                        line_number=0,
                        anomaly_type='Rule-Based Anomaly',
                        anomaly_score=len(anomaly_indicators) / 4.0,
                        code_snippet='',
                        deviation_factors=anomaly_indicators,
                        risk_assessment='Medium',
                        similar_patterns=[]
                    )
                    anomalies.append(anomaly)
                    
        except Exception as e:
            logger.warning(f"Rule-based anomaly detection failed: {e}")
            
        return anomalies
    
    def _calculate_cyclomatic_complexity(self, content: str) -> int:
        """Calculate cyclomatic complexity."""
        complexity = 1
        decision_points = ['if', 'else', 'elseif', 'while', 'for', 'foreach', 'switch', 'case', 'catch']
        
        for keyword in decision_points:
            complexity += len(re.findall(rf'\b{keyword}\b', content, re.IGNORECASE))
            
        return complexity
    
    def _calculate_nesting_depth(self, content: str) -> int:
        """Calculate maximum nesting depth."""
        depth = 0
        max_depth = 0
        
        for char in content:
            if char == '{':
                depth += 1
                max_depth = max(max_depth, depth)
            elif char == '}':
                depth = max(0, depth - 1)
                
        return max_depth
    
    def _count_dangerous_functions(self, content: str) -> int:
        """Count dangerous function usage."""
        dangerous_functions = [
            'eval', 'exec', 'system', 'shell_exec', 'passthru',
            'mysql_query', 'mysqli_query', 'unserialize'
        ]
        
        count = 0
        for func in dangerous_functions:
            count += len(re.findall(rf'\b{func}\s*\(', content, re.IGNORECASE))
            
        return count
    
    def _count_user_input_usage(self, content: str) -> int:
        """Count user input usage."""
        user_inputs = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER']
        
        count = 0
        for input_var in user_inputs:
            count += len(re.findall(re.escape(input_var), content))
            
        return count
    
    def _count_output_functions(self, content: str) -> int:
        """Count output function usage."""
        output_functions = ['echo', 'print', 'printf', 'var_dump', 'print_r']
        
        count = 0
        for func in output_functions:
            count += len(re.findall(rf'\b{func}\s*[\(\s]', content, re.IGNORECASE))
            
        return count
    
    def _build_baseline_patterns(self, repo_path: str) -> Dict[str, Any]:
        """Build baseline patterns from the codebase."""
        baseline = {
            'average_complexity': 0,
            'average_file_size': 0,
            'common_patterns': [],
            'safe_function_usage': {}
        }
        
        try:
            complexities = []
            file_sizes = []
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                complexities.append(self._calculate_cyclomatic_complexity(content))
                file_sizes.append(len(content))
            
            if complexities:
                baseline['average_complexity'] = np.mean(complexities)
                baseline['average_file_size'] = np.mean(file_sizes)
                
        except Exception as e:
            logger.warning(f"Baseline building failed: {e}")
            
        return baseline
    
    def _identify_deviation_factors(self, file_info: Dict) -> List[str]:
        """Identify what factors make a file anomalous."""
        factors = []
        
        if file_info['complexity'] > 15:
            factors.append('high_complexity')
        
        if file_info['dangerous_function_count'] > 3:
            factors.append('excessive_dangerous_functions')
        
        if file_info['nesting_depth'] > 6:
            factors.append('deep_nesting')
        
        if file_info['user_input_usage'] > 8:
            factors.append('heavy_user_input_usage')
        
        return factors
    
    def _combine_and_rank_anomalies(self, statistical: List[StatisticalAnomaly],
                                   ml_anomalies: List[CodeAnomaly], 
                                   repo_path: str) -> List[CodeAnomaly]:
        """Combine and rank all detected anomalies."""
        all_anomalies = ml_anomalies.copy()
        
        # Convert statistical anomalies to CodeAnomaly format
        for stat_anomaly in statistical:
            for file_path in stat_anomaly.files_affected:
                anomaly = CodeAnomaly(
                    anomaly_id=f"stat_{hash(file_path)[:8]}",
                    file_path=file_path,
                    line_number=0,
                    anomaly_type='Statistical Anomaly',
                    anomaly_score=min(stat_anomaly.deviation_score / 3.0, 1.0),
                    code_snippet='',
                    deviation_factors=[stat_anomaly.metric_name],
                    risk_assessment='Medium',
                    similar_patterns=[]
                )
                all_anomalies.append(anomaly)
        
        # Rank by anomaly score
        all_anomalies.sort(key=lambda x: x.anomaly_score, reverse=True)
        
        return all_anomalies[:20]  # Return top 20 anomalies
    
    def _initialize_ml_models(self):
        """Initialize machine learning models."""
        try:
            if self.model_path and Path(self.model_path).exists():
                # Load pre-trained models
                self.isolation_forest = joblib.load(f"{self.model_path}/isolation_forest.joblib")
                self.vectorizer = joblib.load(f"{self.model_path}/vectorizer.joblib")
                self.scaler = joblib.load(f"{self.model_path}/scaler.joblib")
                logger.info("Loaded pre-trained anomaly detection models")
            else:
                # Initialize new models
                self.isolation_forest = IsolationForest(contamination=0.1, random_state=42)
                self.vectorizer = TfidfVectorizer(max_features=1000)
                self.scaler = StandardScaler()
                logger.info("Initialized new anomaly detection models")
                
        except Exception as e:
            logger.warning(f"ML model initialization failed: {e}")