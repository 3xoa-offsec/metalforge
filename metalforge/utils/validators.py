"""
METALFORGE AI Input Validators
Validation functions for user inputs and configuration
"""

import re
import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

def validate_repo_url(url: str) -> bool:
    """
    Validate GitHub repository URL format.
    
    Args:
        url: Repository URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not url or not isinstance(url, str):
        return False
    
    patterns = [
        r'^https://github\.com/[\w\-\.]+/[\w\-\.]+/?$',
        r'^https://github\.com/[\w\-\.]+/[\w\-\.]+\.git$',
        r'^git@github\.com:[\w\-\.]+/[\w\-\.]+\.git$',
        r'^https://gitlab\.com/[\w\-\.]+/[\w\-\.]+/?$',
        r'^https://bitbucket\.org/[\w\-\.]+/[\w\-\.]+/?$'
    ]
    
    return any(re.match(pattern, url.strip()) for pattern in patterns)

def validate_output_dir(dir_path: str) -> bool:
    """
    Validate output directory path.
    
    Args:
        dir_path: Directory path to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not dir_path or not isinstance(dir_path, str):
        return False
    
    try:
        path = Path(dir_path)
        
        # Check if path exists and is not a file
        if path.exists() and not path.is_dir():
            return False
            
        # Check if parent directory is writable
        parent = path.parent
        if parent.exists() and not os.access(parent, os.W_OK):
            return False
            
        return True
        
    except (OSError, ValueError):
        return False

def validate_api_key(api_key: Optional[str]) -> bool:
    """
    Validate Gemini API key format.
    
    Args:
        api_key: API key to validate
        
    Returns:
        True if valid or None, False if invalid format
    """
    if api_key is None:
        return True  # None is acceptable (will use Ollama)
    
    if not isinstance(api_key, str):
        return False
    
    # Basic format validation for Gemini API keys
    # They typically start with 'AI' and are 39 characters long
    if len(api_key) < 20:  # Minimum reasonable length
        return False
    
    # Check for obvious invalid patterns
    invalid_patterns = [
        'your-api-key',
        'api-key-here',
        'replace-me',
        'example'
    ]
    
    return not any(pattern in api_key.lower() for pattern in invalid_patterns)

def validate_framework(framework: str) -> bool:
    """
    Validate framework name.
    
    Args:
        framework: Framework name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not framework or not isinstance(framework, str):
        return False
    
    valid_frameworks = [
        'generic', 'laravel', 'wordpress', 'symfony', 
        'codeigniter', 'cakephp', 'yii', 'zend', 'phalcon'
    ]
    
    return framework.lower() in valid_frameworks

def validate_vulnerability_types(vuln_types: str) -> bool:
    """
    Validate vulnerability types string.
    
    Args:
        vuln_types: Comma-separated vulnerability types
        
    Returns:
        True if valid, False otherwise
    """
    if not vuln_types or not isinstance(vuln_types, str):
        return False
    
    valid_types = [
        'sqli', 'xss', 'rce', 'lfi', 'rfi', 'csrf', 
        'xxe', 'idor', 'auth', 'crypto', 'injection'
    ]
    
    types = [t.strip().lower() for t in vuln_types.split(',')]
    return all(t in valid_types for t in types if t)

def validate_log_level(level: str) -> bool:
    """
    Validate logging level.
    
    Args:
        level: Log level to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not level or not isinstance(level, str):
        return False
    
    valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
    return level.upper() in valid_levels