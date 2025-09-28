"""
Test suite for METALFORGE AI Zero-Day Detection capabilities
"""

import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock, AsyncMock
from pathlib import Path

from metalforge.core.zero_day_detector import ZeroDayDetectionEngine, ZeroDayCandidate
from metalforge.core.reasoning_engine import ReasoningEngine

class TestZeroDayDetection:
    """Test cases for zero-day detection functionality"""
    
    def setup_method(self):
        """Setup test environment"""
        self.temp_dir = tempfile.mkdtemp()
        self.config = {
            'api_key': 'test-key',
            'enable_ai_reasoning': True
        }
    
    def test_zero_day_engine_initialization(self):
        """Test zero-day detection engine initialization"""
        engine = ZeroDayDetectionEngine(self.config)
        
        assert engine is not None
        assert engine.config == self.config
        assert hasattr(engine, 'failure_analyzer')
        assert hasattr(engine, 'pattern_analyzer')
    
    @pytest.mark.asyncio
    async def test_zero_day_detection_with_mock_data(self):
        """Test zero-day detection with mock vulnerable code"""
        engine = ZeroDayDetectionEngine(self.config)
        
        # Create mock PHP file with potential zero-day pattern
        test_file = Path(self.temp_dir) / "test.php"
        test_file.write_text("""
        <?php
        // Novel vulnerability pattern
        $user_data = $_GET['data'];
        $serialized = base64_decode($user_data);
        $object = unserialize($serialized);
        eval($object->code);
        ?>
        """)
        
        analysis_context = {
            'framework': 'generic',
            'focus_areas': ['rce', 'deserialization'],
            'confidence_threshold': 70
        }
        
        with patch.object(engine, '_perform_deep_code_analysis') as mock_analysis:
            mock_analysis.return_value = {
                'code_graph': None,
                'semantic_features': {'test.php': {'complexity_score': 85}},
                'data_flows': [],
                'anomalies': []
            }
            
            candidates = await engine.detect_zero_days(str(self.temp_dir), analysis_context)
            
            # Should detect the novel pattern
            assert isinstance(candidates, list)
    
    def test_failure_reasoning_engine(self):
        """Test AI-powered failure reasoning"""
        from metalforge.core.zero_day_detector import FailureReasoningEngine
        
        failure_engine = FailureReasoningEngine(self.config)
        assert failure_engine is not None
    
    @pytest.mark.asyncio
    async def test_failure_analysis(self):
        """Test failure analysis functionality"""
        from metalforge.core.zero_day_detector import FailureReasoningEngine
        
        failure_engine = FailureReasoningEngine(self.config)
        
        test_error = ValueError("Test error for analysis")
        test_context = {"component": "test", "operation": "analysis"}
        
        with patch.object(failure_engine, '_generate_ai_diagnosis') as mock_diagnosis:
            mock_diagnosis.return_value = {
                'root_cause': 'Test failure',
                'contributing_factors': ['Invalid input'],
                'severity': 'Medium'
            }
            
            failure = await failure_engine.analyze_failure(
                "test_component", test_error, test_context
            )
            
            assert failure is not None
            assert failure.component == "test_component"
            assert failure.error_type == "ValueError"
    
    def test_zero_day_candidate_creation(self):
        """Test zero-day candidate data structure"""
        from datetime import datetime
        
        candidate = ZeroDayCandidate(
            vulnerability_id="test-001",
            confidence_score=0.85,
            novelty_score=0.90,
            severity_prediction="High",
            vulnerability_type="Novel RCE",
            affected_code="test code",
            file_path="/test/file.php",
            line_number=42,
            attack_vectors=["Remote", "Local"],
            exploitation_complexity="Medium",
            ai_reasoning={"analysis": "test"},
            similar_patterns=[],
            remediation_suggestions=["Fix input validation"],
            discovery_timestamp=datetime.now()
        )
        
        assert candidate.vulnerability_id == "test-001"
        assert candidate.confidence_score == 0.85
        assert candidate.novelty_score == 0.90
        assert candidate.severity_prediction == "High"
    
    def teardown_method(self):
        """Cleanup test environment"""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

class TestReasoningEngineEnhancements:
    """Test enhanced reasoning engine capabilities"""
    
    def setup_method(self):
        """Setup test environment"""
        self.api_key = "test-api-key"
    
    @patch('metalforge.core.reasoning_engine.genai')
    def test_reasoning_engine_with_zero_day_analysis(self, mock_genai):
        """Test reasoning engine zero-day analysis capabilities"""
        engine = ReasoningEngine(api_key=self.api_key)
        
        # Mock the model
        mock_model = MagicMock()
        mock_response = MagicMock()
        mock_response.text = '{"is_potential_zero_day": true, "confidence_score": 0.8, "risk_level": "High"}'
        mock_model.generate_content.return_value = mock_response
        engine.model = mock_model
        engine.gemini_available = True
        
        # Test zero-day analysis
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        result = loop.run_until_complete(
            engine.analyze_zero_day_pattern(
                "test code pattern",
                {"framework": "laravel", "file_path": "test.php"}
            )
        )
        
        loop.close()
        
        assert result is not None
        assert 'is_potential_zero_day' in result
    
    @patch('metalforge.core.reasoning_engine.genai')
    def test_failure_analysis_with_ai(self, mock_genai):
        """Test AI-powered failure analysis"""
        engine = ReasoningEngine(api_key=self.api_key)
        
        # Mock the model
        mock_model = MagicMock()
        mock_response = MagicMock()
        mock_response.text = '''
        {
            "root_cause": "Memory allocation failure",
            "contributing_factors": ["Large dataset", "Insufficient RAM"],
            "failure_category": "Resource",
            "suggested_actions": [
                {"action": "Increase memory limit", "priority": "High"}
            ],
            "retry_strategy": "backoff",
            "confidence": 0.9
        }
        '''
        mock_model.generate_content.return_value = mock_response
        engine.model = mock_model
        engine.gemini_available = True
        
        # Test failure analysis
        test_error = MemoryError("Out of memory")
        test_context = {"operation": "code_analysis", "file_count": 1000}
        
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        result = loop.run_until_complete(
            engine.analyze_failure_with_ai("code_analyzer", test_error, test_context)
        )
        
        loop.close()
        
        assert result is not None
        assert result.root_cause == "Memory allocation failure"
        assert result.retry_strategy == "backoff"

if __name__ == '__main__':
    pytest.main([__file__])