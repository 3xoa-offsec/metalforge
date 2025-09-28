# metalforge-ai/plugins/semantic_analyzer.py
# Advanced AI-Powered Code Understanding Module for METALFORGE AI
# Uses Microsoft CodeBERT for deep semantic vulnerability detection and zero-day identification

import logging
import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict
import numpy as np
import hashlib
import time

from rich.console import Console
from rich.progress import (
    Progress, 
    SpinnerColumn, 
    TextColumn, 
    BarColumn, 
    TaskProgressColumn,
    MofNCompleteColumn
)
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax

from metalforge.plugins.base_analyzer import BaseAnalyzer, AnalyzerConfig

# Try to import transformers with graceful fallback
try:
    from transformers import AutoTokenizer, AutoModel, pipeline
    from sentence_transformers import SentenceTransformer
    import torch
    from torch.nn.functional import cosine_similarity
    import torch.nn.functional as F
    import google.generativeai as genai
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False

logger = logging.getLogger(__name__)

if not TRANSFORMERS_AVAILABLE:
    logger.warning("Transformers library not available - CodeBERT disabled")

def initialize_ai_model(api_key: str, model_name: str = 'gemma'):
    """Initialize either Gemma or Gemini model based on configuration"""
    if not api_key:
        logger.error(f"No API key provided for {model_name} model")
        return None

    try:
        genai.configure(api_key=api_key)
        
        if model_name.lower() == 'gemma':
            model = genai.GenerativeModel('gemma-3b-it')
        else:
            model = genai.GenerativeModel('gemini-pro')
            
        return model
    except Exception as e:
        logger.error(f"Failed to initialize {model_name} model: {e}")
        return None

@dataclass
class ZeroDayPattern:
    """Zero-day vulnerability pattern detected by semantic analysis"""
    pattern_id: str
    code_snippet: str
    novelty_score: float
    semantic_similarity: float
    vulnerability_indicators: List[str]
    confidence: float
    file_path: str
    line_number: int

@dataclass
class SemanticFinding:
    """Structured semantic analysis finding"""
    vulnerability_type: str
    confidence: float
    code_snippet: str
    embedding_similarity: float
    pattern_matches: List[str]
    context_analysis: Dict[str, Any]
    model_used: str

@dataclass
class CodeEmbedding:
    """Code embedding with metadata"""
    vector: np.ndarray
    code_hash: str
    vulnerability_type: str
    confidence: float

class AdvancedSemanticAnalyzer:
    """
    Advanced semantic analyzer using Microsoft CodeBERT for deep code understanding,
    zero-day detection, and novel vulnerability pattern identification.
    Integrates with knowledge base and provides context-aware vulnerability detection.
    """
    
    def __init__(self, model_name: str = "microsoft/codebert-base", 
                 knowledge_base_path: str = "knowledge", 
                 enable_embeddings: bool = True,
                 enable_zero_day_detection: bool = True):
        """
        Initialize advanced semantic analyzer with CodeBERT and zero-day detection.
        
        Args:
            model_name: CodeBERT model to use
            knowledge_base_path: Path to knowledge base for pattern matching
            enable_embeddings: Whether to use embedding-based similarity
            enable_zero_day_detection: Enable zero-day vulnerability detection
        """
        self.console = Console()
        self.knowledge_base_path = Path(knowledge_base_path)
        self.enable_embeddings = enable_embeddings
        self.enable_zero_day_detection = enable_zero_day_detection
        self.model_loaded = False
        
        # Initialize models and components
        self.tokenizer = None
        self.model = None
        self.sentence_transformer = None
        self.vulnerability_embeddings = {}
        self.zero_day_patterns = []
        
        # Zero-day detection components
        self.known_vulnerability_embeddings = {}
        self.novelty_threshold = 0.7
        self.zero_day_confidence_threshold = 0.8
        
        if TRANSFORMERS_AVAILABLE:
            self._initialize_models(model_name)
            if enable_zero_day_detection:
                self._initialize_zero_day_detection()
        else:
            logger.warning("CodeBERT unavailable - using fallback semantic analysis")
        
        # Load vulnerability patterns for semantic matching
        self.vulnerability_patterns = self._load_semantic_patterns()
        self.codebert_threshold = 0.75  # Confidence threshold
        
        logger.info(f"Advanced semantic analyzer initialized - CodeBERT: {self.model_loaded}, Zero-Day: {enable_zero_day_detection}")

    async def detect_zero_day_patterns(self, code_snippet: str, context: Dict[str, Any] = None) -> List[ZeroDayPattern]:
        """
        Detect potential zero-day vulnerability patterns using advanced semantic analysis.
        
        Args:
            code_snippet: PHP code snippet to analyze
            context: Additional context about the code
            
        Returns:
            List of potential zero-day patterns detected
        """
        if not self.enable_zero_day_detection or not self.model_loaded:
            return []
        
        logger.info("🎯 Analyzing code for zero-day patterns")
        
        try:
            zero_day_patterns = []
            
            # Generate embedding for the code snippet
            code_embedding = await self._generate_code_embedding_async(code_snippet)
            if code_embedding is None:
                return []
            
            # Calculate novelty score
            novelty_score = await self._calculate_pattern_novelty(code_embedding, code_snippet)
            
            # Check semantic similarity with known vulnerabilities
            similarity_analysis = await self._analyze_semantic_similarity(code_embedding, code_snippet)
            
            # Detect vulnerability indicators
            vuln_indicators = self._detect_vulnerability_indicators(code_snippet)
            
            # Create zero-day pattern if criteria are met
            if (novelty_score > self.novelty_threshold and 
                similarity_analysis['max_similarity'] < 0.8 and  # Not too similar to known patterns
                len(vuln_indicators) > 0):
                
                pattern = ZeroDayPattern(
                    pattern_id=hashlib.md5(f"{code_snippet}{time.time()}".encode()).hexdigest()[:12],
                    code_snippet=code_snippet[:500],  # Truncate for storage
                    novelty_score=novelty_score,
                    semantic_similarity=similarity_analysis['max_similarity'],
                    vulnerability_indicators=vuln_indicators,
                    confidence=self._calculate_zero_day_confidence(novelty_score, similarity_analysis, vuln_indicators),
                    file_path=context.get('file_path', 'unknown') if context else 'unknown',
                    line_number=context.get('line_number', 0) if context else 0
                )
                
                if pattern.confidence > self.zero_day_confidence_threshold:
                    zero_day_patterns.append(pattern)
                    logger.info(f"🚨 Potential zero-day pattern detected - Confidence: {pattern.confidence:.2f}")
            
            return zero_day_patterns
            
        except Exception as e:
            logger.error(f"Zero-day pattern detection failed: {e}")
            return []

    def analyze_code_semantics(self, code: str, context: Dict) -> List[Dict]:
        """
        Main entry point for semantic analysis with zero-day detection.
        
        Args:
            code: Code to analyze
            context: Analysis context
            
        Returns:
            List of semantic findings
        """
        findings = []
        
        # Traditional vulnerability detection
        traditional_result = self.detect_vulnerable_patterns(code, context)
        if traditional_result.get('vulnerable', False):
            findings.append({
                'type': traditional_result.get('type', 'Unknown'),
                'confidence': int(traditional_result.get('confidence', 0) * 100),
                'line': 0,  # Would need line tracking for real implementation
                'code_snippet': code[:200],
                'category': 'Semantic',
                'severity': 'Medium'
            })
        
        # Zero-day detection (async call wrapped)
        if self.enable_zero_day_detection:
            try:
                import asyncio
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                zero_day_patterns = loop.run_until_complete(
                    self.detect_zero_day_patterns(code, context)
                )
                loop.close()
                
                for pattern in zero_day_patterns:
                    findings.append({
                        'type': 'Zero-Day Candidate',
                        'confidence': int(pattern.confidence * 100),
                        'line': pattern.line_number,
                        'code_snippet': pattern.code_snippet,
                        'category': 'Zero-Day',
                        'severity': 'Critical',
                        'novelty_score': pattern.novelty_score,
                        'vulnerability_indicators': pattern.vulnerability_indicators
                    })
                    
            except Exception as e:
                logger.warning(f"Zero-day detection failed: {e}")
        
        return findings

    def detect_vulnerable_patterns(self, code_snippet: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Detect vulnerable patterns using CodeBERT semantic analysis.
        
        Args:
            code_snippet: PHP code snippet to analyze
            context: Additional context about the code location
            
        Returns:
            Semantic analysis results with confidence scores
        """
        if not self.model_loaded:
            return self._fallback_semantic_analysis(code_snippet, context)
        
        try:
            # Multi-stage semantic analysis
            analysis_stages = [
                self._codebert_classification,
                self._embedding_similarity_analysis,
                self._pattern_based_semantic_matching,
                self._context_aware_validation
            ]
            
            results = []
            for stage in analysis_stages:
                stage_result = stage(code_snippet, context or {})
                if stage_result:
                    results.append(stage_result)
            
            # Correlate results from different stages
            final_result = self._correlate_semantic_results(results, code_snippet)
            return final_result
            
        except Exception as e:
            logger.error(f"Semantic analysis failed: {e}")
            return self._fallback_semantic_analysis(code_snippet, context)

    def analyze_entire_file(self, file_path: Path, context: Dict[str, Any] = None) -> List[SemanticFinding]:
        """
        Perform semantic analysis on an entire PHP file.
        
        Args:
            file_path: Path to PHP file
            context: File and application context
            
        Returns:
            List of semantic findings with locations
        """
        findings = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            
            # Split into logical code blocks for analysis
            code_blocks = self._extract_code_blocks(content)
            
            for block_num, code_block in enumerate(code_blocks, 1):
                block_context = {
                    'file_path': str(file_path),
                    'block_number': block_num,
                    'total_blocks': len(code_blocks),
                    'block_size': len(code_block)
                }
                if context:
                    block_context.update(context)
                
                analysis_result = self.detect_vulnerable_patterns(code_block, block_context)
                
                if analysis_result.get('vulnerable', False):
                    finding = SemanticFinding(
                        vulnerability_type=analysis_result.get('type', 'Unknown'),
                        confidence=analysis_result.get('confidence', 0),
                        code_snippet=code_block[:500],  # Truncate for storage
                        embedding_similarity=analysis_result.get('similarity', 0),
                        pattern_matches=analysis_result.get('pattern_matches', []),
                        context_analysis=analysis_result.get('context', {}),
                        model_used=analysis_result.get('model_used', 'fallback')
                    )
                    findings.append(finding)
                    
        except Exception as e:
            logger.error(f"File semantic analysis failed for {file_path}: {e}")
            
        return findings

    def _initialize_models(self, model_name: str):
        """Initialize CodeBERT models with error handling."""
        try:
            logger.info(f"Loading CodeBERT model: {model_name}")
            
            # Load base tokenizer and model
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            self.model = AutoModel.from_pretrained(model_name)
            
            # Load for sequence classification if available
            try:
                self.classifier = pipeline(
                    "text-classification",
                    model=model_name,
                    tokenizer=self.tokenizer
                )
            except:
                logger.warning("CodeBERT classifier not available, using base model")
                self.classifier = None
            
            # Set device
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            self.model.to(self.device)
            self.model.eval()
            
            # Initialize sentence transformer for zero-day detection
            if self.enable_zero_day_detection:
                try:
                    self.sentence_transformer = SentenceTransformer('all-MiniLM-L6-v2')
                    logger.info("✅ Sentence Transformer loaded for zero-day detection")
                except Exception as e:
                    logger.warning(f"Sentence Transformer initialization failed: {e}")
            
            self.model_loaded = True
            logger.info("✅ CodeBERT models loaded successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize CodeBERT models: {e}")
            self.model_loaded = False

    def _initialize_zero_day_detection(self):
        """Initialize zero-day detection components"""
        try:
            # Load known vulnerability patterns for comparison
            self._load_known_vulnerability_embeddings()
            
            # Initialize novelty detection baseline
            self._initialize_novelty_baseline()
            
            logger.info("✅ Zero-day detection components initialized")
            
        except Exception as e:
            logger.warning(f"Zero-day detection initialization failed: {e}")
            self.enable_zero_day_detection = False

    def _load_known_vulnerability_embeddings(self):
        """Load embeddings for known vulnerability patterns"""
        if not self.sentence_transformer:
            return
        
        known_patterns = [
            # SQL Injection patterns
            "mysql_query with user input concatenation",
            "mysqli_query with unsanitized parameters",
            "PDO query with string interpolation",
            
            # XSS patterns
            "echo user input without escaping",
            "print unsanitized GET parameter",
            "innerHTML with user data",
            
            # RCE patterns
            "eval with user input",
            "system command with user parameter",
            "exec with unsanitized input",
            
            # File inclusion patterns
            "include with user-controlled path",
            "require with dynamic filename",
            "file_get_contents with user input"
        ]
        
        try:
            embeddings = self.sentence_transformer.encode(known_patterns)
            
            for i, pattern in enumerate(known_patterns):
                self.known_vulnerability_embeddings[pattern] = embeddings[i]
                
            logger.info(f"Loaded {len(known_patterns)} known vulnerability embeddings")
            
        except Exception as e:
            logger.warning(f"Failed to load known vulnerability embeddings: {e}")

    def _initialize_novelty_baseline(self):
        """Initialize baseline for novelty detection"""
        # This would typically load from a trained model or dataset
        # For now, we'll use a simple threshold-based approach
        self.novelty_baseline = {
            'common_functions': ['echo', 'print', 'mysql_query', 'mysqli_query'],
            'common_patterns': ['$_GET', '$_POST', '$_REQUEST'],
            'safe_functions': ['htmlspecialchars', 'mysqli_real_escape_string', 'filter_input']
        }

    async def _generate_code_embedding_async(self, code_snippet: str) -> Optional[np.ndarray]:
        """Generate CodeBERT embedding for code snippet (async version)"""
        if not self.model_loaded:
            return None
            
        try:
            # Run in executor to avoid blocking
            import asyncio
            loop = asyncio.get_event_loop()
            
            def generate_embedding():
                inputs = self.tokenizer(
                    code_snippet,
                    return_tensors="pt",
                    truncation=True,
                    max_length=512,
                    padding=True
                )
                
                with torch.no_grad():
                    outputs = self.model(**inputs)
                    # Use [CLS] token embedding as sentence embedding
                    embedding = outputs.last_hidden_state[:, 0, :].cpu().numpy()
                    
                return embedding.flatten()
            
            embedding = await loop.run_in_executor(None, generate_embedding)
            return embedding
            
        except Exception as e:
            logger.warning(f"Async embedding generation failed: {e}")
            return None

    async def _calculate_pattern_novelty(self, code_embedding: np.ndarray, code_snippet: str) -> float:
        """Calculate how novel a code pattern is"""
        try:
            novelty_score = 0.5  # Base novelty
            
            # Check against common patterns
            common_indicators = 0
            for common_func in self.novelty_baseline['common_functions']:
                if common_func in code_snippet.lower():
                    common_indicators += 1
            
            # Reduce novelty for common patterns
            if common_indicators > 0:
                novelty_score -= (common_indicators * 0.1)
            
            # Increase novelty for unusual combinations
            unusual_combinations = self._detect_unusual_combinations(code_snippet)
            novelty_score += (len(unusual_combinations) * 0.2)
            
            # Semantic novelty based on embedding distance
            if self.known_vulnerability_embeddings:
                min_distance = float('inf')
                for known_embedding in self.known_vulnerability_embeddings.values():
                    distance = np.linalg.norm(code_embedding - known_embedding)
                    min_distance = min(min_distance, distance)
                
                # Normalize distance to 0-1 range and add to novelty
                semantic_novelty = min(min_distance / 10.0, 1.0)
                novelty_score += semantic_novelty * 0.3
            
            return max(0.0, min(1.0, novelty_score))
            
        except Exception as e:
            logger.warning(f"Novelty calculation failed: {e}")
            return 0.5

    async def _analyze_semantic_similarity(self, code_embedding: np.ndarray, code_snippet: str) -> Dict[str, Any]:
        """Analyze semantic similarity with known vulnerability patterns"""
        try:
            similarities = {}
            max_similarity = 0.0
            most_similar_pattern = None
            
            for pattern, known_embedding in self.known_vulnerability_embeddings.items():
                similarity = np.dot(code_embedding, known_embedding) / (
                    np.linalg.norm(code_embedding) * np.linalg.norm(known_embedding)
                )
                
                similarities[pattern] = float(similarity)
                
                if similarity > max_similarity:
                    max_similarity = similarity
                    most_similar_pattern = pattern
            
            return {
                'similarities': similarities,
                'max_similarity': max_similarity,
                'most_similar_pattern': most_similar_pattern
            }
            
        except Exception as e:
            logger.warning(f"Semantic similarity analysis failed: {e}")
            return {'similarities': {}, 'max_similarity': 0.0, 'most_similar_pattern': None}

    def _detect_vulnerability_indicators(self, code_snippet: str) -> List[str]:
        """Detect indicators that suggest potential vulnerabilities"""
        indicators = []
        
        # User input indicators
        user_input_patterns = [r'\$_GET\[', r'\$_POST\[', r'\$_REQUEST\[', r'\$_COOKIE\[']
        for pattern in user_input_patterns:
            if re.search(pattern, code_snippet):
                indicators.append(f"user_input_{pattern}")
        
        # Dangerous function indicators
        dangerous_functions = ['eval', 'exec', 'system', 'shell_exec', 'passthru', 'mysql_query']
        for func in dangerous_functions:
            if func in code_snippet.lower():
                indicators.append(f"dangerous_function_{func}")
        
        # Output indicators
        output_patterns = [r'echo\s+', r'print\s+', r'printf\s*\(']
        for pattern in output_patterns:
            if re.search(pattern, code_snippet):
                indicators.append(f"output_{pattern}")
        
        # File operation indicators
        file_operations = ['include', 'require', 'file_get_contents', 'fopen', 'readfile']
        for op in file_operations:
            if op in code_snippet.lower():
                indicators.append(f"file_operation_{op}")
        
        return indicators

    def _detect_unusual_combinations(self, code_snippet: str) -> List[str]:
        """Detect unusual combinations of functions/patterns that might indicate novel vulnerabilities"""
        unusual_combinations = []
        
        # Check for unusual function combinations
        functions_in_code = re.findall(r'\b(\w+)\s*\(', code_snippet)
        
        # Unusual combinations that might indicate novel attack vectors
        unusual_patterns = [
            (['serialize', 'unserialize'], 'serialization_chain'),
            (['base64_decode', 'eval'], 'encoded_execution'),
            (['file_get_contents', 'eval'], 'remote_code_inclusion'),
            (['preg_replace', '/e'], 'regex_execution'),
            (['create_function', 'call_user_func'], 'dynamic_function_creation')
        ]
        
        for pattern_funcs, pattern_name in unusual_patterns:
            if all(func in functions_in_code for func in pattern_funcs):
                unusual_combinations.append(pattern_name)
        
        return unusual_combinations

    def _calculate_zero_day_confidence(self, novelty_score: float, similarity_analysis: Dict, 
                                     vuln_indicators: List[str]) -> float:
        """Calculate confidence score for zero-day detection"""
        try:
            # Base confidence from novelty
            confidence = novelty_score * 0.4
            
            # Boost confidence for low similarity with known patterns
            if similarity_analysis['max_similarity'] < 0.5:
                confidence += 0.3
            elif similarity_analysis['max_similarity'] < 0.7:
                confidence += 0.2
            
            # Boost confidence for vulnerability indicators
            indicator_score = min(len(vuln_indicators) * 0.1, 0.3)
            confidence += indicator_score
            
            return max(0.0, min(1.0, confidence))
            
        except Exception as e:
            logger.warning(f"Confidence calculation failed: {e}")
            return 0.5

    def _codebert_classification(self, code_snippet: str, context: Dict) -> Optional[Dict]:
        """Perform CodeBERT-based vulnerability classification."""
        if not self.model_loaded or not self.classifier:
            return None
            
        try:
            # Preprocess code for classification
            processed_code = self._preprocess_code_for_classification(code_snippet)
            
            # Classify using CodeBERT
            classification_result = self.classifier(processed_code[:512])  # Truncate to model limits
            
            if classification_result:
                best_result = classification_result[0]
                return {
                    'stage': 'codebert_classification',
                    'vulnerable': best_result['label'] in ['vulnerable', 'unsafe'],
                    'type': self._map_label_to_vulnerability(best_result['label']),
                    'confidence': best_result['score'],
                    'model_used': 'codebert_classifier'
                }
                
        except Exception as e:
            logger.warning(f"CodeBERT classification failed: {e}")
            
        return None

    def _embedding_similarity_analysis(self, code_snippet: str, context: Dict) -> Optional[Dict]:
        """Analyze code using embedding similarity with known vulnerabilities."""
        if not self.model_loaded or not self.enable_embeddings:
            return None
            
        try:
            # Generate embedding for current code
            code_embedding = self._generate_code_embedding(code_snippet)
            
            if code_embedding is None:
                return None
            
            # Compare with known vulnerability embeddings
            similarities = {}
            for vuln_type, vuln_embedding in self.vulnerability_embeddings.items():
                similarity = cosine_similarity(
                    torch.tensor(code_embedding).unsqueeze(0),
                    torch.tensor(vuln_embedding.vector).unsqueeze(0)
                ).item()
                similarities[vuln_type] = similarity
            
            # Find best match
            if similarities:
                best_type = max(similarities.items(), key=lambda x: x[1])
                if best_type[1] > 0.6:  # Similarity threshold
                    return {
                        'stage': 'embedding_similarity',
                        'vulnerable': True,
                        'type': best_type[0],
                        'confidence': best_type[1],
                        'similarity': best_type[1],
                        'model_used': 'codebert_embeddings'
                    }
                    
        except Exception as e:
            logger.warning(f"Embedding similarity analysis failed: {e}")
            
        return None

    def _pattern_based_semantic_matching(self, code_snippet: str, context: Dict) -> Optional[Dict]:
        """Perform pattern-based semantic matching."""
        try:
            matches = []
            processed_code = code_snippet.lower()
            
            for pattern_category, patterns in self.vulnerability_patterns.items():
                for pattern_name, pattern_data in patterns.items():
                    pattern = pattern_data.get('semantic_pattern', '')
                    if pattern and self._semantic_pattern_match(processed_code, pattern):
                        matches.append({
                            'category': pattern_category,
                            'pattern': pattern_name,
                            'confidence': pattern_data.get('confidence', 0.7)
                        })
            
            if matches:
                best_match = max(matches, key=lambda x: x['confidence'])
                return {
                    'stage': 'semantic_pattern_matching',
                    'vulnerable': True,
                    'type': best_match['category'],
                    'confidence': best_match['confidence'],
                    'pattern_matches': [m['pattern'] for m in matches],
                    'model_used': 'semantic_patterns'
                }
                
        except Exception as e:
            logger.warning(f"Pattern-based semantic matching failed: {e}")
            
        return None

    def _context_aware_validation(self, code_snippet: str, context: Dict) -> Optional[Dict]:
        """Perform context-aware validation of findings."""
        # Analyze code context to validate findings
        context_features = self._extract_context_features(code_snippet, context)
        
        # Apply context-based validation rules
        validation_score = self._validate_with_context(context_features)
        
        if validation_score > 0.7:
            return {
                'stage': 'context_validation',
                'vulnerable': True,
                'type': context_features.get('likely_vulnerability', 'Unknown'),
                'confidence': validation_score,
                'context': context_features,
                'model_used': 'context_analysis'
            }
            
        return None

    def _generate_code_embedding(self, code_snippet: str) -> Optional[np.ndarray]:
        """Generate CodeBERT embedding for code snippet."""
        if not self.model_loaded:
            return None
            
        try:
            inputs = self.tokenizer(
                code_snippet,
                return_tensors="pt",
                truncation=True,
                max_length=512,
                padding=True
            ).to(self.device)
            
            with torch.no_grad():
                outputs = self.model(**inputs)
                # Use [CLS] token embedding as sentence embedding
                embedding = outputs.last_hidden_state[:, 0, :].cpu().numpy()
                
            return embedding.flatten()
            
        except Exception as e:
            logger.warning(f"Embedding generation failed: {e}")
            return None

    def _semantic_pattern_match(self, code: str, pattern: str) -> bool:
        """Check if code matches semantic pattern."""
        try:
            # Simple keyword-based matching (could be enhanced with NLP)
            pattern_terms = pattern.lower().split()
            code_terms = set(re.findall(r'\b\w+\b', code.lower()))
            
            matching_terms = len(set(pattern_terms) & code_terms)
            similarity = matching_terms / len(pattern_terms) if pattern_terms else 0
            
            return similarity > 0.5  # Threshold for semantic match
            
        except Exception as e:
            logger.warning(f"Semantic pattern matching failed: {e}")
            return False

    def _extract_context_features(self, code_snippet: str, context: Dict) -> Dict[str, Any]:
        """Extract contextual features for validation."""
        features = {
            'code_length': len(code_snippet),
            'has_superglobals': any(g in code_snippet for g in ['$_GET', '$_POST', '$_REQUEST']),
            'has_database_calls': any(c in code_snippet for c in ['mysql_', 'mysqli_', 'query(']),
            'has_output_functions': any(f in code_snippet for f in ['echo', 'print', 'printf']),
            'has_execution_functions': any(f in code_snippet for f in ['exec', 'system', 'shell_exec']),
            'file_context': context.get('file_path', 'unknown')
        }
        
        # Determine likely vulnerability based on features
        if features['has_database_calls'] and features['has_superglobals']:
            features['likely_vulnerability'] = 'sql_injection'
        elif features['has_output_functions'] and features['has_superglobals']:
            features['likely_vulnerability'] = 'xss'
        elif features['has_execution_functions'] and features['has_superglobals']:
            features['likely_vulnerability'] = 'rce'
        else:
            features['likely_vulnerability'] = 'unknown'
            
        return features

    def _validate_with_context(self, context_features: Dict) -> float:
        """Validate findings based on context features."""
        score = 0.0
        
        # Score based on feature combinations
        if context_features['has_superglobals']:
            score += 0.3
            
        if context_features['has_database_calls'] and context_features['has_superglobals']:
            score += 0.4
            
        if context_features['has_output_functions'] and context_features['has_superglobals']:
            score += 0.4
            
        if context_features['has_execution_functions'] and context_features['has_superglobals']:
            score += 0.5
            
        return min(score, 1.0)

    def _correlate_semantic_results(self, results: List[Dict], code_snippet: str) -> Dict[str, Any]:
        """Correlate results from multiple analysis stages."""
        if not results:
            return {'vulnerable': False, 'confidence': 0, 'type': 'Safe'}
        
        # Weight different analysis methods
        method_weights = {
            'codebert_classification': 0.4,
            'embedding_similarity': 0.3,
            'semantic_pattern_matching': 0.2,
            'context_validation': 0.1
        }
        
        weighted_confidence = 0
        total_weight = 0
        vulnerability_types = []
        
        for result in results:
            weight = method_weights.get(result['stage'], 0.1)
            if result.get('vulnerable', False):
                weighted_confidence += result.get('confidence', 0) * weight
                vulnerability_types.append(result.get('type', 'Unknown'))
                total_weight += weight
        
        if total_weight > 0 and weighted_confidence / total_weight > self.codebert_threshold:
            # Use most frequent vulnerability type
            from collections import Counter
            most_common_type = Counter(vulnerability_types).most_common(1)[0][0] if vulnerability_types else 'Unknown'
            
            return {
                'vulnerable': True,
                'type': most_common_type,
                'confidence': weighted_confidence / total_weight,
                'analysis_stages': [r['stage'] for r in results],
                'model_used': 'multi_method_correlation'
            }
        else:
            return {
                'vulnerable': False,
                'confidence': weighted_confidence / total_weight if total_weight > 0 else 0,
                'type': 'Safe',
                'analysis_stages': [r['stage'] for r in results]
            }

    def _preprocess_code_for_classification(self, code_snippet: str) -> str:
        """Preprocess code for CodeBERT classification."""
        # Remove excessive whitespace and comments
        cleaned = re.sub(r'//.*?$|/\*.*?\*/', '', code_snippet, flags=re.MULTILINE | re.DOTALL)
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()
        return cleaned

    def _map_label_to_vulnerability(self, label: str) -> str:
        """Map CodeBERT labels to vulnerability types."""
        label_mapping = {
            'vulnerable': 'Unknown',
            'unsafe': 'Unknown',
            'sql': 'sql_injection',
            'xss': 'xss',
            'rce': 'rce',
            'injection': 'sql_injection'
        }
        return label_mapping.get(label.lower(), 'Unknown')

    def _load_semantic_patterns(self) -> Dict[str, Any]:
        """Load semantic patterns from knowledge base."""
        try:
            # This would load from knowledge base files
            # For now, provide basic patterns
            return {
                'sql_injection': {
                    'unsafe_query': {
                        'semantic_pattern': 'user input database query',
                        'confidence': 0.8
                    }
                },
                'xss': {
                    'unsafe_output': {
                        'semantic_pattern': 'user input output without sanitization',
                        'confidence': 0.7
                    }
                }
            }
        except Exception as e:
            logger.warning(f"Failed to load semantic patterns: {e}")
            return {}

    def _fallback_semantic_analysis(self, code_snippet: str, context: Dict) -> Dict[str, Any]:
        """Fallback semantic analysis when CodeBERT is unavailable."""
        logger.warning("Using fallback semantic analysis")
        
        # Simple rule-based fallback
        if any(pattern in code_snippet.lower() for pattern in ['mysql_query', 'mysqli_query']):
            if any(sg in code_snippet for sg in ['$_GET', '$_POST']):
                return {
                    'vulnerable': True,
                    'type': 'sql_injection',
                    'confidence': 0.6,
                    'model_used': 'fallback_rules'
                }
        
        return {
            'vulnerable': False,
            'confidence': 0.3,
            'type': 'Safe',
            'model_used': 'fallback_rules'
        }

    def _extract_code_blocks(self, content: str) -> List[str]:
        """Extract logical code blocks from file content."""
        blocks = []
        
        # Split by functions, classes, and significant structures
        pattern = r'(function\s+\w+.*?\{.*?\})|(class\s+\w+.*?\{.*?\})|(if\s*\(.*?\)\s*\{.*?\})'
        matches = re.findall(pattern, content, re.DOTALL)
        
        for match in matches:
            # Take the first non-empty group
            block = next((m for m in match if m), '')
            if block and len(block) > 10:  # Minimum size
                blocks.append(block)
        
        # If no structured blocks found, split by lines
        if not blocks:
            lines = content.split('\n')
            current_block = []
            for line in lines:
                if line.strip() and not line.strip().startswith('//'):
                    current_block.append(line)
                elif current_block:
                    blocks.append('\n'.join(current_block))
                    current_block = []
            if current_block:
                blocks.append('\n'.join(current_block))
        
        return blocks

class SemanticAnalysisError(Exception):
    """Custom exception for semantic analysis errors."""
    pass

# Utility function for quick semantic analysis
def quick_semantic_analysis(code_snippet: str) -> Dict[str, Any]:
    """Perform quick semantic analysis on code snippet."""
    analyzer = AdvancedSemanticAnalyzer()
    return analyzer.detect_vulnerable_patterns(code_snippet)

if __name__ == "__main__":
    # Test the semantic analyzer
    analyzer = AdvancedSemanticAnalyzer()
    
    # Test with vulnerable code snippet
    test_code = """
    $user_input = $_GET['id'];
    $query = "SELECT * FROM users WHERE id = " . $user_input;
    $result = mysql_query($query);
    """
    
    result = analyzer.detect_vulnerable_patterns(test_code)
    print(f"Semantic analysis result: {result}")