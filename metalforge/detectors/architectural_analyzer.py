"""
METALFORGE AI Architectural Anti-Pattern Detection
Finds systemic architectural issues that lead to zero-day vulnerabilities
"""

import logging
import re
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from collections import defaultdict

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

logger = logging.getLogger(__name__)

@dataclass
class ArchitecturalFlaw:
    """Represents an architectural security flaw"""
    flaw_id: str
    flaw_type: str
    severity: str
    affected_components: List[str]
    description: str
    attack_scenarios: List[str]
    remediation_strategy: str
    confidence_score: float

@dataclass
class AccessControlFlaw:
    """Specific access control architectural flaw"""
    controller_files: List[str]
    missing_authorization: List[str]
    privilege_escalation_paths: List[str]
    bypass_mechanisms: List[str]

class ArchitecturalAntiPatternDetector:
    """
    Detects systemic architectural issues that create zero-day vulnerability opportunities.
    """
    
    def __init__(self):
        self.console = Console()
        self.architectural_patterns = self._initialize_architectural_patterns()
        
    def detect_architectural_flaws(self, repo_path: str, app_map: Dict) -> List[ArchitecturalFlaw]:
        """
        Find systemic architectural issues that lead to zero-days.
        
        Args:
            repo_path: Path to repository
            app_map: Application structure map
            
        Returns:
            List of detected architectural flaws
        """
        logger.info("Detecting architectural anti-patterns")
        
        try:
            flaws = []
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                
                task = progress.add_task("Analyzing architecture...", total=6)
                
                # 1. Authentication bypass patterns
                progress.update(task, description="Checking authentication patterns...")
                auth_flaws = self._detect_authentication_bypasses(repo_path, app_map)
                flaws.extend(auth_flaws)
                progress.advance(task)
                
                # 2. Broken access control architectures
                progress.update(task, description="Analyzing access control...")
                access_flaws = self._detect_broken_access_control(repo_path, app_map)
                flaws.extend(access_flaws)
                progress.advance(task)
                
                # 3. Insecure direct object references
                progress.update(task, description="Checking object references...")
                idor_flaws = self._detect_insecure_direct_object_references(repo_path)
                flaws.extend(idor_flaws)
                progress.advance(task)
                
                # 4. Session management flaws
                progress.update(task, description="Analyzing session management...")
                session_flaws = self._detect_session_management_flaws(repo_path)
                flaws.extend(session_flaws)
                progress.advance(task)
                
                # 5. Input validation architecture
                progress.update(task, description="Checking input validation...")
                validation_flaws = self._detect_input_validation_flaws(repo_path)
                flaws.extend(validation_flaws)
                progress.advance(task)
                
                # 6. Cryptographic implementation flaws
                progress.update(task, description="Analyzing cryptographic patterns...")
                crypto_flaws = self._detect_cryptographic_flaws(repo_path)
                flaws.extend(crypto_flaws)
                progress.advance(task)
            
            logger.info(f"Detected {len(flaws)} architectural flaws")
            return flaws
            
        except Exception as e:
            logger.error(f"Architectural analysis failed: {e}")
            return []
    
    def _detect_authentication_bypasses(self, repo_path: str, app_map: Dict) -> List[ArchitecturalFlaw]:
        """Detect complex authentication bypass patterns."""
        flaws = []
        
        try:
            # Look for authentication-related files
            auth_files = []
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                if any(keyword in content.lower() for keyword in ['auth', 'login', 'session']):
                    auth_files.append(php_file)
            
            # Analyze authentication patterns
            for auth_file in auth_files:
                content = auth_file.read_text(encoding='utf-8', errors='ignore')
                
                # Check for common bypass patterns
                bypass_patterns = [
                    (r'if\s*\(\s*\$_SESSION\[.*?\]\s*==\s*[\'"]admin[\'"]', 'Hardcoded admin check'),
                    (r'if\s*\(\s*\$_GET\[.*?\]\s*==\s*[\'"]bypass[\'"]', 'GET parameter bypass'),
                    (r'if\s*\(\s*empty\s*\(\s*\$password\s*\)', 'Empty password acceptance'),
                    (r'md5\s*\(\s*\$password\s*\)\s*==', 'Weak password hashing')
                ]
                
                for pattern, description in bypass_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        flaws.append(ArchitecturalFlaw(
                            flaw_id=f"auth_bypass_{hash(str(auth_file))}_{hash(pattern)}[:8]",
                            flaw_type='Authentication Bypass',
                            severity='Critical',
                            affected_components=[str(auth_file.relative_to(repo_path))],
                            description=f"Potential authentication bypass: {description}",
                            attack_scenarios=[
                                'Direct parameter manipulation',
                                'Session hijacking',
                                'Privilege escalation'
                            ],
                            remediation_strategy='Implement proper authentication framework',
                            confidence_score=0.8
                        ))
                        
        except Exception as e:
            logger.warning(f"Authentication bypass detection failed: {e}")
            
        return flaws
    
    def _detect_broken_access_control(self, repo_path: str, app_map: Dict) -> List[ArchitecturalFlaw]:
        """Detect broken access control architectures."""
        flaws = []
        
        try:
            # Find controller files
            controller_files = []
            for php_file in Path(repo_path).rglob("*Controller.php"):
                controller_files.append(php_file)
            
            # Also check for files with 'controller' in path
            for php_file in Path(repo_path).rglob("*.php"):
                if 'controller' in str(php_file).lower():
                    controller_files.append(php_file)
            
            missing_auth_controllers = []
            
            for controller in controller_files:
                content = controller.read_text(encoding='utf-8', errors='ignore')
                
                # Check for missing authorization checks
                has_auth_check = any(pattern in content.lower() for pattern in [
                    'authorize', 'permission', 'role', 'middleware', 'guard'
                ])
                
                has_sensitive_operations = any(pattern in content.lower() for pattern in [
                    'delete', 'update', 'admin', 'user', 'password'
                ])
                
                if has_sensitive_operations and not has_auth_check:
                    missing_auth_controllers.append(str(controller.relative_to(repo_path)))
            
            if missing_auth_controllers:
                flaws.append(ArchitecturalFlaw(
                    flaw_id=f"access_control_{hash(str(missing_auth_controllers))}_{hash(str(controller))}_{hash(str(has_sensitive_operations))}_{hash(str(has_auth_check))}[:8]",
                    flaw_type='Broken Access Control',
                    severity='High',
                    affected_components=missing_auth_controllers,
                    description='Controllers with sensitive operations lack authorization checks',
                    attack_scenarios=[
                        'Unauthorized data access',
                        'Privilege escalation',
                        'Administrative function abuse'
                    ],
                    remediation_strategy='Implement role-based access control (RBAC)',
                    confidence_score=0.85
                ))
                
        except Exception as e:
            logger.warning(f"Access control detection failed: {e}")
            
        return flaws
    
    def _detect_insecure_direct_object_references(self, repo_path: str) -> List[ArchitecturalFlaw]:
        """Detect insecure direct object reference patterns."""
        flaws = []
        
        try:
            idor_files = []
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Look for IDOR patterns
                idor_patterns = [
                    r'\$_GET\[.*?id.*?\].*?SELECT',
                    r'\$_POST\[.*?id.*?\].*?DELETE',
                    r'WHERE\s+id\s*=\s*\$_GET',
                    r'file_get_contents\s*\([^)]*\$_GET'
                ]
                
                for pattern in idor_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        idor_files.append(str(php_file.relative_to(repo_path)))
                        break
            
            if idor_files:
                flaws.append(ArchitecturalFlaw(
                    flaw_id=f"idor_{hash(str(idor_files))}_{hash(str(pattern))}[:8]",
                    flaw_type='Insecure Direct Object References',
                    severity='High',
                    affected_components=idor_files,
                    description='Direct object access without authorization checks',
                    attack_scenarios=[
                        'Unauthorized data access',
                        'Data manipulation',
                        'Information disclosure'
                    ],
                    remediation_strategy='Implement indirect object references with authorization',
                    confidence_score=0.9
                ))
                
        except Exception as e:
            logger.warning(f"IDOR detection failed: {e}")
            
        return flaws
    
    def _detect_session_management_flaws(self, repo_path: str) -> List[ArchitecturalFlaw]:
        """Detect session management architectural flaws."""
        flaws = []
        
        try:
            session_issues = []
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Check for session management issues
                if 'session_start' in content:
                    # Check for insecure session patterns
                    insecure_patterns = [
                        (r'session_start\s*\(\s*\).*?session_regenerate_id', 'Missing session regeneration'),
                        (r'\$_SESSION\[.*?\]\s*=\s*\$_GET', 'Session pollution'),
                        (r'session_id\s*\(\s*\$_GET', 'Session ID manipulation')
                    ]
                    
                    for pattern, issue in insecure_patterns:
                        if re.search(pattern, content, re.IGNORECASE | re.DOTALL):
                            session_issues.append({
                                'file': str(php_file.relative_to(repo_path)),
                                'issue': issue
                            })
            
            if session_issues:
                flaws.append(ArchitecturalFlaw(
                    flaw_id=f"session_{hash(str(session_issues))}_{hash(str(issue))}[:8]",
                    flaw_type='Session Management Flaws',
                    severity='Medium',
                    affected_components=[issue['file'] for issue in session_issues],
                    description='Insecure session management implementation',
                    attack_scenarios=[
                        'Session hijacking',
                        'Session fixation',
                        'Session pollution'
                    ],
                    remediation_strategy='Implement secure session management practices',
                    confidence_score=0.75
                ))
                
        except Exception as e:
            logger.warning(f"Session management analysis failed: {e}")
            
        return flaws
    
    def _detect_input_validation_flaws(self, repo_path: str) -> List[ArchitecturalFlaw]:
        """Detect systemic input validation architectural flaws."""
        flaws = []
        
        try:
            validation_issues = []
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Check for missing input validation
                has_user_input = any(pattern in content for pattern in [
                    '$_GET', '$_POST', '$_REQUEST', '$_COOKIE'
                ])
                
                has_validation = any(pattern in content.lower() for pattern in [
                    'filter_', 'validate', 'sanitize', 'escape', 'htmlspecialchars'
                ])
                
                if has_user_input and not has_validation:
                    validation_issues.append(str(php_file.relative_to(repo_path)))
            
            if len(validation_issues) > 5:  # Systemic issue threshold
                flaws.append(ArchitecturalFlaw(
                    flaw_id=f"validation_{hash(str(validation_issues))}_{hash(str(has_user_input))}_{hash(str(has_validation))}[:8]",
                    flaw_type='Systemic Input Validation Failure',
                    severity='High',
                    affected_components=validation_issues[:10],  # Limit display
                    description='Widespread lack of input validation across application',
                    attack_scenarios=[
                        'Mass injection attacks',
                        'Data corruption',
                        'System compromise'
                    ],
                    remediation_strategy='Implement centralized input validation framework',
                    confidence_score=0.9
                ))
                
        except Exception as e:
            logger.warning(f"Input validation analysis failed: {e}")
            
        return flaws
    
    def _detect_cryptographic_flaws(self, repo_path: str) -> List[ArchitecturalFlaw]:
        """Detect cryptographic implementation flaws."""
        flaws = []
        
        try:
            crypto_issues = []
            
            for php_file in Path(repo_path).rglob("*.php"):
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Check for weak cryptographic patterns
                weak_crypto_patterns = [
                    (r'md5\s*\([^)]*password', 'Weak password hashing with MD5'),
                    (r'sha1\s*\([^)]*password', 'Weak password hashing with SHA1'),
                    (r'base64_encode\s*\([^)]*password', 'Base64 encoding for passwords'),
                    (r'mcrypt_', 'Deprecated mcrypt usage'),
                    (r'rand\s*\(\s*\)', 'Weak random number generation')
                ]
                
                for pattern, issue in weak_crypto_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        crypto_issues.append({
                            'file': str(php_file.relative_to(repo_path)),
                            'issue': issue,
                            'pattern': pattern
                        })
            
            if crypto_issues:
                flaws.append(ArchitecturalFlaw(
                    flaw_id=f"crypto_{hash(str(crypto_issues))}_{hash(str(issue))}_{hash(str(pattern))}[:8]",
                    flaw_type='Cryptographic Implementation Flaws',
                    severity='High',
                    affected_components=[issue['file'] for issue in crypto_issues],
                    description='Weak cryptographic implementations detected',
                    attack_scenarios=[
                        'Password cracking',
                        'Cryptographic attacks',
                        'Data decryption'
                    ],
                    remediation_strategy='Implement strong cryptographic practices',
                    confidence_score=0.95
                ))
                
        except Exception as e:
            logger.warning(f"Cryptographic analysis failed: {e}")
            
        return flaws
    
    def _initialize_architectural_patterns(self) -> Dict[str, Any]:
        """Initialize architectural anti-patterns database."""
        return {
            'authentication_bypasses': [
                'hardcoded_credentials',
                'weak_session_management',
                'missing_authorization_checks'
            ],
            'access_control_flaws': [
                'missing_rbac',
                'privilege_escalation_paths',
                'insecure_direct_references'
            ],
            'data_exposure_patterns': [
                'information_disclosure',
                'debug_information_leakage',
                'error_message_exposure'
            ]
        }