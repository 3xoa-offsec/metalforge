"""
Test suite for METALFORGE AI main module
"""

import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock
from click.testing import CliRunner

from metalforge.main import main
from metalforge.utils.validators import validate_repo_url, validate_output_dir

class TestMainCLI:
    """Test cases for main CLI interface"""
    
    def setup_method(self):
        """Setup test environment"""
        self.runner = CliRunner()
        self.temp_dir = tempfile.mkdtemp()
    
    def test_help_command(self):
        """Test help command displays correctly"""
        result = self.runner.invoke(main, ['--help'])
        assert result.exit_code == 0
        assert 'METALFORGE AI' in result.output
        assert '--repo-url' in result.output
    
    def test_missing_repo_url(self):
        """Test error when repo URL is missing"""
        result = self.runner.invoke(main, [])
        assert result.exit_code != 0
    
    def test_invalid_repo_url(self):
        """Test error with invalid repository URL"""
        result = self.runner.invoke(main, [
            '--repo-url', 'invalid-url',
            '--api-key', 'test-key'
        ])
        assert result.exit_code == 1
        assert 'Invalid GitHub repository URL' in result.output
    
    def test_valid_repo_url_validation(self):
        """Test repository URL validation"""
        valid_urls = [
            'https://github.com/user/repo',
            'https://github.com/user/repo.git',
            'git@github.com:user/repo.git'
        ]
        
        for url in valid_urls:
            assert validate_repo_url(url), f"URL should be valid: {url}"
    
    def test_invalid_repo_url_validation(self):
        """Test invalid repository URL validation"""
        invalid_urls = [
            'not-a-url',
            'https://example.com/repo',
            'ftp://github.com/user/repo',
            ''
        ]
        
        for url in invalid_urls:
            assert not validate_repo_url(url), f"URL should be invalid: {url}"
    
    def test_output_directory_validation(self):
        """Test output directory validation"""
        # Valid directory
        assert validate_output_dir(self.temp_dir)
        
        # Invalid directory (file instead of directory)
        test_file = os.path.join(self.temp_dir, 'test.txt')
        with open(test_file, 'w') as f:
            f.write('test')
        assert not validate_output_dir(test_file)
    
    @patch('metalforge.main.AnalysisOrchestrator')
    def test_successful_analysis_flow(self, mock_orchestrator):
        """Test successful analysis flow"""
        # Mock orchestrator
        mock_instance = MagicMock()
        mock_instance.execute_full_workflow.return_value = {
            'report': {'vulnerabilities': []},
            'exploits': [],
            'metadata': {'timestamp': '2024-01-01T00:00:00'}
        }
        mock_orchestrator.return_value = mock_instance
        
        # Set environment variable for API key
        with patch.dict(os.environ, {'GEMINI_API_KEY': 'test-api-key'}):
            result = self.runner.invoke(main, [
                '--repo-url', 'https://github.com/test/repo',
                '--output-dir', self.temp_dir,
                '--framework', 'laravel',
                '--focus', 'sqli,xss'
            ])
        
        # Should not exit with error
        assert result.exit_code == 0
        
        # Orchestrator should be called
        mock_orchestrator.assert_called_once()
        mock_instance.execute_full_workflow.assert_called_once()
    
    def test_ollama_flag(self):
        """Test --use-ollama flag"""
        with patch('metalforge.main.AnalysisOrchestrator') as mock_orchestrator:
            mock_instance = MagicMock()
            mock_instance.execute_full_workflow.return_value = {
                'report': {'vulnerabilities': []},
                'exploits': [],
                'metadata': {'timestamp': '2024-01-01T00:00:00'}
            }
            mock_orchestrator.return_value = mock_instance
            
            result = self.runner.invoke(main, [
                '--repo-url', 'https://github.com/test/repo',
                '--output-dir', self.temp_dir,
                '--use-ollama'
            ])
            
            # Should work without API key when using Ollama
            assert result.exit_code == 0
    
    def test_research_mode_flag(self):
        """Test research mode flag"""
        with patch('metalforge.main.AnalysisOrchestrator') as mock_orchestrator:
            mock_instance = MagicMock()
            mock_instance.execute_full_workflow.return_value = {
                'report': {'vulnerabilities': []},
                'exploits': [],
                'metadata': {'timestamp': '2024-01-01T00:00:00'}
            }
            mock_orchestrator.return_value = mock_instance
            
            with patch.dict(os.environ, {'GEMINI_API_KEY': 'test-api-key'}):
                result = self.runner.invoke(main, [
                    '--repo-url', 'https://github.com/test/repo',
                    '--output-dir', self.temp_dir,
                    '--research-mode'
                ])
            
            assert result.exit_code == 0
            
            # Check that research mode was passed to orchestrator
            call_args = mock_instance.execute_full_workflow.call_args
            assert call_args[1]['research_mode'] is True
    
    def teardown_method(self):
        """Cleanup test environment"""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

if __name__ == '__main__':
    pytest.main([__file__])