# metalforge-ai/targets/file_discoverer.py
# Advanced Codebase Intelligence Module for METALFORGE AI
# Comprehensive codebase analysis with framework detection, architecture mapping, and security insights

import logging
import os
import re
import json
import yaml
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass
from collections import defaultdict, Counter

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
from rich.tree import Tree
from rich.syntax import Syntax
from rich import print as rprint

# Set up logging
logger = logging.getLogger(__name__)

@dataclass
class FrameworkSignature:
    """Framework detection signature"""
    name: str
    confidence: int
    files: List[str]
    directories: List[str]
    patterns: Dict[str, List[str]]
    metadata_patterns: Dict[str, Any]

@dataclass
class CodebaseMetrics:
    """Comprehensive codebase metrics"""
    total_files: int
    php_files: int
    js_files: int
    config_files: int
    test_files: int
    total_lines: int
    average_file_size: float
    largest_file: Tuple[str, int]
    framework: str
    framework_confidence: int

@dataclass
class SecurityHotspot:
    """Security hotspot identification"""
    file_path: Path
    line_number: int
    category: str
    risk_level: str
    description: str
    context: str

class AdvancedCodebaseMapper:
    """
    Advanced codebase intelligence system with deep framework detection,
    architecture analysis, and security hotspot identification.
    """
    
    def __init__(self):
        """Initialize the advanced codebase mapper."""
        self.console = Console()
        self.framework_signatures = self._initialize_framework_signatures()
        self.security_patterns = self._initialize_security_patterns()
        
        logger.info("Advanced codebase mapper initialized")

    def analyze_application_structure(self, repo_path: str) -> Dict[str, Any]:
        """
        Perform comprehensive codebase analysis with multi-layer intelligence.
        
        Args:
            repo_path: Path to the repository to analyze
            
        Returns:
            Detailed application structure with framework detection, metrics, and security insights
        """
        repo_path = Path(repo_path)
        
        if not repo_path.exists():
            raise ValueError(f"Repository path does not exist: {repo_path}")
        
        self.console.print(Panel.fit(
            f"[bold cyan]Analyzing:[/bold cyan] {repo_path.name}\n"
            f"[bold cyan]Path:[/bold cyan] {repo_path}",
            title="🔍 Codebase Intelligence Analysis",
            border_style="blue"
        ))
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            MofNCompleteColumn(),
            console=self.console,
            expand=True
        ) as progress:
            
            # Phase 1: Basic Discovery
            task_basic = progress.add_task("[blue]Phase 1: Basic discovery...", total=5)
            file_manifest = self._discover_files(repo_path, progress, task_basic)
            
            # Phase 2: Framework Detection
            task_framework = progress.add_task("[green]Phase 2: Framework analysis...", total=4)
            framework_analysis = self._detect_framework_advanced(repo_path, file_manifest, progress, task_framework)
            
            # Phase 3: Architecture Mapping
            task_arch = progress.add_task("[yellow]Phase 3: Architecture mapping...", total=6)
            architecture_map = self._map_architecture(repo_path, framework_analysis, progress, task_arch)
            
            # Phase 4: Security Analysis
            task_sec = progress.add_task("[red]Phase 4: Security assessment...", total=3)
            security_insights = self._analyze_security_hotspots(repo_path, file_manifest, progress, task_sec)
            
            # Compile comprehensive results
            app_map = self._compile_application_map(
                repo_path, 
                file_manifest, 
                framework_analysis, 
                architecture_map, 
                security_insights
            )
            
            self._display_analysis_summary(app_map)
            
            return app_map

    def _discover_files(self, repo_path: Path, progress: Progress, task_id: int) -> Dict[str, List[Path]]:
        """Discover and categorize all files in the repository."""
        file_categories = {
            'php_files': [],
            'js_files': [],
            'config_files': [],
            'template_files': [],
            'asset_files': [],
            'test_files': [],
            'documentation': [],
            'executables': [],
            'other_files': []
        }
        
        file_extensions = {
            '.php': 'php_files',
            '.js': 'js_files',
            '.ts': 'js_files',
            '.json': 'config_files',
            '.yaml': 'config_files',
            '.yml': 'config_files',
            '.xml': 'config_files',
            '.ini': 'config_files',
            '.conf': 'config_files',
            '.html': 'template_files',
            '.twig': 'template_files',
            '.blade.php': 'template_files',
            '.css': 'asset_files',
            '.scss': 'asset_files',
            '.png': 'asset_files',
            '.jpg': 'asset_files',
            '.svg': 'asset_files',
            '.test.php': 'test_files',
            '.spec.php': 'test_files',
            '.md': 'documentation',
            '.txt': 'documentation',
            '.sh': 'executables',
            '.py': 'executables'
        }
        
        special_files = {
            'composer.json': 'config_files',
            'package.json': 'config_files',
            'dockerfile': 'config_files',
            '.env': 'config_files',
            'webpack.config.js': 'config_files',
            'gulpfile.js': 'config_files',
            'gruntfile.js': 'config_files'
        }
        
        total_files = 0
        for root, dirs, files in os.walk(repo_path):
            # Skip common directories that don't contain application code
            skip_dirs = {'.git', 'node_modules', 'vendor', 'cache', 'logs', 'tmp'}
            dirs[:] = [d for d in dirs if d not in skip_dirs]
                
            for file in files:
                file_path = Path(root) / file
                relative_path = file_path.relative_to(repo_path)
                
                # Check special files first
                category = None
                for special_file, special_category in special_files.items():
                    if special_file.lower() == file.lower():
                        category = special_category
                        break
                
                # Check by extension
                if not category:
                    for ext, ext_category in file_extensions.items():
                        if file.lower().endswith(ext):
                            category = ext_category
                            break
                
                # Default category for unmatched files
                if not category:
                    category = 'other_files'
                
                if category in file_categories:
                    file_categories[category].append(relative_path)
                else:
                    file_categories['other_files'].append(relative_path)
                
                total_files += 1
                
                # Update progress periodically
                if total_files % 100 == 0:
                    progress.update(task_id, description=f"[blue]Discovered {total_files} files...")
        
        progress.update(task_id, completed=5)
        logger.info(f"Discovered {total_files} files across {len(file_categories)} categories")
        
        return file_categories

    def _detect_framework_advanced(self, repo_path: Path, file_manifest: Dict, progress: Progress, task_id: int) -> Dict[str, Any]:
        """Advanced framework detection with confidence scoring."""
        progress.update(task_id, description="[green]Analyzing framework signatures...")
        
        framework_scores = defaultdict(int)
        detected_frameworks = []
        
        # Score based on file presence
        for framework_name, signature in self.framework_signatures.items():
            score = 0
            
            # Check for required files
            for required_file in signature.files:
                if any(required_file in str(path) for path in file_manifest.get('config_files', [])):
                    score += 10
            
            # Check for required directories
            for required_dir in signature.directories:
                if (repo_path / required_dir).exists():
                    score += 8
            
            # Check content patterns in key files
            score += self._score_content_patterns(repo_path, signature.patterns)
            
            if score > 0:
                framework_scores[framework_name] = score
                detected_frameworks.append({
                    'name': framework_name,
                    'score': score,
                    'confidence': min(100, score)
                })
        
        progress.advance(task_id)
        progress.update(task_id, description="[green]Analyzing composer dependencies...")
        
        # Analyze Composer dependencies for additional clues
        composer_analysis = self._analyze_composer_dependencies(repo_path)
        if composer_analysis:
            for framework in detected_frameworks:
                if framework['name'] in composer_analysis.get('framework_packages', []):
                    framework['score'] += 20
                    framework['confidence'] = min(100, framework['score'])
        
        progress.advance(task_id)
        progress.update(task_id, description="[green]Detecting architecture patterns...")
        
        # Detect MVC and other architectural patterns
        architecture_patterns = self._detect_architecture_patterns(repo_path, file_manifest)
        
        progress.advance(task_id)
        progress.update(task_id, description="[green]Finalizing framework detection...")
        
        # Determine primary framework
        primary_framework = "generic"
        confidence = 0
        
        if detected_frameworks:
            detected_frameworks.sort(key=lambda x: x['score'], reverse=True)
            primary_framework = detected_frameworks[0]['name']
            confidence = detected_frameworks[0]['confidence']
        
        progress.advance(task_id)
        
        return {
            'primary_framework': primary_framework,
            'confidence': confidence,
            'detected_frameworks': detected_frameworks,
            'composer_analysis': composer_analysis,
            'architecture_patterns': architecture_patterns
        }

    def _score_content_patterns(self, repo_path: Path, patterns: Dict[str, List[str]]) -> int:
        """Score framework detection based on content patterns."""
        score = 0
        
        for file_pattern, content_patterns in patterns.items():
            matching_files = list(repo_path.rglob(file_pattern))
            
            for file_path in matching_files[:5]:  # Limit to first 5 matches
                try:
                    content = file_path.read_text(encoding='utf-8', errors='ignore')
                    
                    for pattern in content_patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            score += 3
                            break  # One pattern match per file is enough
                            
                except Exception:
                    continue
        
        return score

    def _analyze_composer_dependencies(self, repo_path: Path) -> Optional[Dict]:
        """Analyze Composer dependencies for framework detection."""
        composer_json = repo_path / 'composer.json'
        composer_lock = repo_path / 'composer.lock'
        
        if not composer_json.exists():
            return None
        
        try:
            with open(composer_json, 'r', encoding='utf-8') as f:
                composer_data = json.load(f)
            
            dependencies = {}
            framework_packages = []
            
            # Check require dependencies
            for dep_type in ['require', 'require-dev']:
                if dep_type in composer_data:
                    dependencies.update(composer_data[dep_type])
            
            # Framework-specific package detection
            framework_packages_map = {
                'laravel': ['laravel/framework', 'illuminate/'],
                'symfony': ['symfony/symfony', 'symfony/framework'],
                'codeigniter': ['codeigniter/framework'],
                'cakephp': ['cakephp/cakephp'],
                'yii': ['yiisoft/yii'],
                'wordpress': ['wordpress/wordpress', 'johnpbloch/wordpress']
            }
            
            for framework, packages in framework_packages_map.items():
                for package in packages:
                    if any(package in dep for dep in dependencies.keys()):
                        framework_packages.append(framework)
                        break
            
            return {
                'dependencies': dependencies,
                'framework_packages': framework_packages,
                'autoload': composer_data.get('autoload', {})
            }
            
        except Exception as e:
            logger.warning(f"Composer analysis failed: {str(e)}")
            return None

    def _detect_architecture_patterns(self, repo_path: Path, file_manifest: Dict) -> List[str]:
        """Detect architectural patterns in the codebase."""
        patterns = []
        
        # MVC Pattern Detection
        if self._detect_mvc_pattern(repo_path, file_manifest):
            patterns.append('mvc')
        
        # Microservices Pattern
        if self._detect_microservices_pattern(repo_path):
            patterns.append('microservices')
        
        # API-First Pattern
        if self._detect_api_pattern(repo_path, file_manifest):
            patterns.append('api_first')
        
        # Monolithic Pattern (default)
        if not patterns:
            patterns.append('monolithic')
        
        return patterns

    def _detect_mvc_pattern(self, repo_path: Path, file_manifest: Dict) -> bool:
        """Detect MVC architectural pattern."""
        mvc_indicators = [
            any('controller' in str(path).lower() for path in file_manifest.get('php_files', [])),
            any('model' in str(path).lower() for path in file_manifest.get('php_files', [])),
            any('view' in str(path).lower() or 'template' in str(path).lower() 
                for path in file_manifest.get('template_files', [])),
            (repo_path / 'app/Controllers').exists() or (repo_path / 'src/Controller').exists()
        ]
        
        return sum(mvc_indicators) >= 3

    def _detect_microservices_pattern(self, repo_path: Path) -> bool:
        """Detect microservices architectural pattern."""
        indicators = [
            (repo_path / 'docker-compose.yml').exists(),
            (repo_path / 'kubernetes').exists(),
            len(list(repo_path.glob('service-*'))) > 0,
            len(list(repo_path.glob('*-service'))) > 0
        ]
        
        return sum(indicators) >= 2

    def _detect_api_pattern(self, repo_path: Path, file_manifest: Dict) -> bool:
        """Detect API-first architectural pattern."""
        api_indicators = [
            any('api' in str(path).lower() for path in file_manifest.get('php_files', [])),
            (repo_path / 'routes/api.php').exists(),
            any(path.name == 'openapi.yaml' or path.name == 'swagger.json' 
                for path in file_manifest.get('config_files', [])),
            len(list(repo_path.rglob('*Controller.php'))) > 5
        ]
        
        return sum(api_indicators) >= 2

    def _map_architecture(self, repo_path: Path, framework_analysis: Dict, progress: Progress, task_id: int) -> Dict[str, Any]:
        """Map the application architecture in detail."""
        progress.update(task_id, description="[yellow]Identifying entry points...")
        entry_points = self._identify_entry_points(repo_path, framework_analysis)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Mapping routes...")
        routes = self._map_routes_advanced(repo_path, framework_analysis)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Analyzing database interactions...")
        database_analysis = self._analyze_database_interactions(repo_path)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Mapping external services...")
        external_services = self._map_external_services(repo_path)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Analyzing authentication...")
        authentication_analysis = self._analyze_authentication(repo_path)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Finalizing architecture map...")
        
        architecture_map = {
            'entry_points': entry_points,
            'routes': routes,
            'database': database_analysis,
            'external_services': external_services,
            'authentication': authentication_analysis,
            'architecture_patterns': framework_analysis.get('architecture_patterns', [])
        }
        
        progress.advance(task_id)
        return architecture_map

    def _identify_entry_points(self, repo_path: Path, framework_analysis: Dict) -> List[Dict]:
        """Identify application entry points."""
        framework = framework_analysis.get('primary_framework', 'generic')
        entry_points = []
        
        # Framework-specific entry points
        entry_point_map = {
            'laravel': [
                {'path': 'public/index.php', 'type': 'web', 'description': 'Main web entry point'},
                {'path': 'artisan', 'type': 'cli', 'description': 'Artisan command line'}
            ],
            'wordpress': [
                {'path': 'index.php', 'type': 'web', 'description': 'Main WordPress entry'},
                {'path': 'wp-admin/index.php', 'type': 'web', 'description': 'Admin dashboard'}
            ],
            'symfony': [
                {'path': 'public/index.php', 'type': 'web', 'description': 'Web front controller'},
                {'path': 'bin/console', 'type': 'cli', 'description': 'Symfony console'}
            ],
            'codeigniter': [
                {'path': 'index.php', 'type': 'web', 'description': 'CodeIgniter front controller'}
            ],
            'generic': [
                {'path': 'index.php', 'type': 'web', 'description': 'Main entry point'},
                {'path': 'api.php', 'type': 'api', 'description': 'API endpoint'}
            ]
        }
        
        # Add framework-specific entry points
        for entry in entry_point_map.get(framework, entry_point_map['generic']):
            entry_path = repo_path / entry['path']
            if entry_path.exists():
                entry_points.append(entry)
        
        # Discover additional entry points
        additional_entries = self._discover_additional_entry_points(repo_path)
        entry_points.extend(additional_entries)
        
        return entry_points

    def _discover_additional_entry_points(self, repo_path: Path) -> List[Dict]:
        """Discover additional entry points through file analysis."""
        additional_entries = []
        
        # Look for common entry point patterns
        entry_patterns = [
            ('*.php', ['index', 'main', 'app', 'bootstrap']),
            ('.html', ['index']),
            ('.py', ['main', 'app', 'run'])
        ]
        
        for ext, patterns in entry_patterns:
            for pattern in patterns:
                for file_path in repo_path.rglob(f'{pattern}{ext}'):
                    if file_path.is_file():
                        relative_path = file_path.relative_to(repo_path)
                        additional_entries.append({
                            'path': str(relative_path),
                            'type': 'web' if ext == '.php' or ext == '.html' else 'script',
                            'description': f'Discovered {pattern} file'
                        })
        
        return additional_entries

    def _map_routes_advanced(self, repo_path: Path, framework_analysis: Dict) -> List[Dict]:
        """Advanced route mapping with parameter detection."""
        framework = framework_analysis.get('primary_framework', 'generic')
        routes = []
        
        # Framework-specific route mapping
        if framework == 'laravel':
            routes.extend(self._parse_laravel_routes(repo_path))
        elif framework == 'symfony':
            routes.extend(self._parse_symfony_routes(repo_path))
        elif framework == 'wordpress':
            routes.extend(self._parse_wordpress_routes(repo_path))
        
        # Generic route discovery
        routes.extend(self._discover_generic_routes(repo_path))
        
        return routes

    def _parse_laravel_routes(self, repo_path: Path) -> List[Dict]:
        """Parse Laravel route files."""
        routes = []
        route_files = ['web.php', 'api.php', 'console.php']
        
        for route_file in route_files:
            route_path = repo_path / 'routes' / route_file
            if route_path.exists():
                try:
                    content = route_path.read_text(encoding='utf-8')
                    
                    # Laravel route patterns
                    route_patterns = [
                        (r'Route::(\w+)\(\s*[\'"]([^\'"]+)[\'"]', 'Laravel Basic Route'),
                        (r'Route::resource\(\s*[\'"]([^\'"]+)[\'"]', 'Laravel Resource'),
                        (r'Route::apiResource\(\s*[\'"]([^\'"]+)[\'"]', 'Laravel API Resource')
                    ]
                    
                    for pattern, route_type in route_patterns:
                        for match in re.finditer(pattern, content):
                            if match.group(1) == 'resource' or match.group(1) == 'apiResource':
                                routes.append({
                                    'method': 'ANY',
                                    'path': f"/{match.group(1)}",
                                    'type': route_type,
                                    'file': str(route_path.relative_to(repo_path))
                                })
                            else:
                                routes.append({
                                    'method': match.group(1).upper(),
                                    'path': match.group(2),
                                    'type': route_type,
                                    'file': str(route_path.relative_to(repo_path))
                                })
                            
                except Exception as e:
                    logger.warning(f"Failed to parse Laravel routes: {str(e)}")
        
        return routes

    def _parse_symfony_routes(self, repo_path: Path) -> List[Dict]:
        """Parse Symfony routing configuration."""
        routes = []
        routing_files = list(repo_path.rglob('*routing*.yaml')) + list(repo_path.rglob('*routing*.yml'))
        
        for routing_file in routing_files:
            try:
                with open(routing_file, 'r', encoding='utf-8') as f:
                    routing_data = yaml.safe_load(f)
                
                if routing_data:
                    for route_name, route_config in routing_data.items():
                        if isinstance(route_config, dict) and 'path' in route_config:
                            routes.append({
                                'method': route_config.get('methods', ['GET'])[0],
                                'path': route_config['path'],
                                'name': route_name,
                                'type': 'Symfony Route',
                                'file': str(routing_file.relative_to(repo_path))
                            })
                            
            except Exception as e:
                logger.warning(f"Failed to parse Symfony routes: {str(e)}")
        
        return routes

    def _parse_wordpress_routes(self, repo_path: Path) -> List[Dict]:
        """Parse WordPress routes and hooks."""
        routes = []
        
        # Look for theme and plugin files that might define routes
        theme_dirs = ['wp-content/themes', 'wp-content/plugins']
        
        for theme_dir in theme_dirs:
            theme_path = repo_path / theme_dir
            if theme_path.exists():
                for php_file in theme_path.rglob('*.php'):
                    try:
                        content = php_file.read_text(encoding='utf-8', errors='ignore')
                        
                        # Look for WordPress action hooks that might indicate routes
                        if 'add_action' in content and ('init' in content or 'wp_loaded' in content):
                            routes.append({
                                'method': 'GET',
                                'path': f'/wordpress-hook',
                                'type': 'WordPress Action',
                                'file': str(php_file.relative_to(repo_path)),
                                'description': 'WordPress action hook'
                            })
                            
                    except Exception:
                        continue
        
        return routes

    def _discover_generic_routes(self, repo_path: Path) -> List[Dict]:
        """Discover routes in generic PHP applications."""
        routes = []
        
        # Look for common routing patterns
        for php_file in repo_path.rglob('*.php'):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                # Look for common routing indicators
                if any(keyword in content for keyword in ['$_GET', '$_POST', '$_REQUEST']):
                    routes.append({
                        'method': 'ANY',
                        'path': f'/{php_file.relative_to(repo_path)}',
                        'type': 'Generic PHP',
                        'file': str(php_file.relative_to(repo_path)),
                        'description': 'Discovered through parameter access'
                    })
                    
                # Look for REST-like patterns
                if any(pattern in content for pattern in ['->get(', '->post(', '->put(', '->delete(']):
                    routes.append({
                        'method': 'REST',
                        'path': f'/api/{php_file.stem}',
                        'type': 'REST Endpoint',
                        'file': str(php_file.relative_to(repo_path)),
                        'description': 'REST-like method detected'
                    })
                    
            except Exception:
                continue
        
        return routes

    def _analyze_database_interactions(self, repo_path: Path) -> Dict[str, Any]:
        """Analyze database interactions and configurations."""
        database_analysis = {
            'drivers_detected': [],
            'config_files': [],
            'orm_usage': False,
            'raw_queries_detected': False,
            'migrations_present': False
        }
        
        # Look for database configuration files
        db_config_patterns = ['database.php', '.env', 'config/database.php', 'app/config/database.php']
        for pattern in db_config_patterns:
            for config_file in repo_path.rglob(pattern):
                database_analysis['config_files'].append(str(config_file.relative_to(repo_path)))
        
        # Detect ORM usage
        orm_indicators = ['Eloquent', 'Doctrine', 'ActiveRecord', '->save()', '->find()', 'EntityManager']
        for php_file in repo_path.rglob('*.php'):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                if any(orm in content for orm in orm_indicators):
                    database_analysis['orm_usage'] = True
                    break
            except Exception:
                continue
        
        # Detect raw SQL queries
        sql_indicators = ['mysql_query', 'mysqli_query', 'SELECT', 'INSERT', 'UPDATE', 'DELETE']
        for php_file in repo_path.rglob('*.php'):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                if any(sql in content for sql in sql_indicators):
                    database_analysis['raw_queries_detected'] = True
                    break
            except Exception:
                continue
        
        # Check for database migrations
        migration_dirs = ['database/migrations', 'migrations', 'db/migrate']
        for migration_dir in migration_dirs:
            if (repo_path / migration_dir).exists():
                database_analysis['migrations_present'] = True
                break
        
        return database_analysis

    def _map_external_services(self, repo_path: Path) -> List[Dict]:
        """Map external services and API integrations."""
        services = []
        
        # Common external service indicators
        service_indicators = {
            'API': ['curl_init', 'file_get_contents', 'HttpClient', 'Guzzle'],
            'Payment': ['Stripe', 'PayPal', 'Braintree'],
            'Email': ['PHPMailer', 'Swift_Mailer', 'mailgun'],
            'Storage': ['AWS', 'S3', 'GoogleCloud', 'Azure'],
            'Cache': ['Redis', 'Memcached', 'APC'],
            'Queue': ['RabbitMQ', 'Beanstalkd', 'SQS']
        }
        
        for php_file in repo_path.rglob('*.php'):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                for service_type, indicators in service_indicators.items():
                    for indicator in indicators:
                        if indicator in content:
                            services.append({
                                'type': service_type,
                                'indicator': indicator,
                                'file': str(php_file.relative_to(repo_path))
                            })
                            break
                            
            except Exception:
                continue
        
        return services

    def _analyze_authentication(self, repo_path: Path) -> Dict[str, Any]:
        """Analyze authentication mechanisms."""
        auth_analysis = {
            'mechanisms_detected': [],
            'session_usage': False,
            'jwt_detected': False,
            'oauth_detected': False,
            'basic_auth_detected': False
        }
        
        auth_indicators = {
            'session': ['session_start', '$_SESSION'],
            'jwt': ['JWT', 'jsonwebtoken'],
            'oauth': ['OAuth', 'oauth2'],
            'basic': ['base64_decode', 'Authorization: Basic']
        }
        
        for php_file in repo_path.rglob('*.php'):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                
                for auth_type, indicators in auth_indicators.items():
                    for indicator in indicators:
                        if indicator in content:
                            if auth_type not in auth_analysis['mechanisms_detected']:
                                auth_analysis['mechanisms_detected'].append(auth_type)
                            
                            # Set specific flags
                            if auth_type == 'session':
                                auth_analysis['session_usage'] = True
                            elif auth_type == 'jwt':
                                auth_analysis['jwt_detected'] = True
                            elif auth_type == 'oauth':
                                auth_analysis['oauth_detected'] = True
                            elif auth_type == 'basic':
                                auth_analysis['basic_auth_detected'] = True
                                
            except Exception:
                continue
        
        return auth_analysis

    def _analyze_security_hotspots(self, repo_path: Path, file_manifest: Dict, progress: Progress, task_id: int) -> List[SecurityHotspot]:
        """Identify security hotspots in the codebase."""
        progress.update(task_id, description="[red]Scanning for security patterns...")
        
        hotspots = []
        php_files = [repo_path / path for path in file_manifest.get('php_files', [])]
        
        # Limit to first 1000 files for performance
        files_to_scan = php_files[:1000]
        
        for i, php_file in enumerate(files_to_scan):
            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                for line_num, line in enumerate(lines, 1):
                    file_hotspots = self._analyze_line_for_security(php_file, line_num, line)
                    hotspots.extend(file_hotspots)
                    
                # Update progress periodically
                if i % 100 == 0:
                    progress.update(task_id, description=f"[red]Scanned {i}/{len(files_to_scan)} files...")
                    
            except Exception:
                continue
        
        progress.advance(task_id)
        progress.update(task_id, description="[red]Prioritizing security findings...")
        
        # Prioritize hotspots
        prioritized_hotspots = self._prioritize_security_hotspots(hotspots)
        
        progress.advance(task_id)
        
        return prioritized_hotspots[:50]  # Return top 50 hotspots

    def _analyze_line_for_security(self, file_path: Path, line_num: int, line: str) -> List[SecurityHotspot]:
        """Analyze a single line for security issues."""
        hotspots = []
        
        security_patterns = [
            # SQL Injection
            (r'mysql_query\s*\([^)]*\$\w+', 'SQL Injection', 'High'),
            (r'mysqli_query\s*\([^)]*\$\w+', 'SQL Injection', 'High'),
            (r'SELECT.*\$\w+', 'SQL Injection', 'Medium'),
            (r'INSERT.*\$\w+', 'SQL Injection', 'Medium'),
            
            # XSS
            (r'echo\s*\$\w+', 'XSS', 'Medium'),
            (r'print\s*\$\w+', 'XSS', 'Medium'),
            (r'<\?=\s*\$\w+', 'XSS', 'High'),
            
            # Command Injection
            (r'system\s*\([^)]*\$\w+', 'Command Injection', 'High'),
            (r'exec\s*\([^)]*\$\w+', 'Command Injection', 'High'),
            (r'passthru\s*\([^)]*\$\w+', 'Command Injection', 'High'),
            (r'shell_exec\s*\([^)]*\$\w+', 'Command Injection', 'High'),
            
            # File Inclusion
            (r'include\s*\([^)]*\$\w+', 'File Inclusion', 'High'),
            (r'require\s*\([^)]*\$\w+', 'File Inclusion', 'High'),
            
            # Unsafe Deserialization
            (r'unserialize\s*\([^)]*\$\w+', 'Unsafe Deserialization', 'High'),
            
            # Weak Cryptography
            (r'md5\s*\([^)]*\$\w+', 'Weak Cryptography', 'Medium'),
            (r'sha1\s*\([^)]*\$\w+', 'Weak Cryptography', 'Medium')
        ]
        
        for pattern, category, risk in security_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                hotspots.append(SecurityHotspot(
                    file_path=file_path,
                    line_number=line_num,
                    category=category,
                    risk_level=risk,
                    description=f"Potential {category} vulnerability",
                    context=line.strip()[:100] + '...' if len(line.strip()) > 100 else line.strip()
                ))
        
        return hotspots

    def _prioritize_security_hotspots(self, hotspots: List[SecurityHotspot]) -> List[SecurityHotspot]:
        """Prioritize security hotspots by risk level."""
        risk_weights = {'High': 3, 'Medium': 2, 'Low': 1}
        
        # Group by file and category
        file_priorities = defaultdict(list)
        for hotspot in hotspots:
            key = (hotspot.file_path, hotspot.category)
            file_priorities[key].append(hotspot)
        
        # Prioritize files with multiple issues of the same type
        prioritized = []
        for (file_path, category), file_hotspots in file_priorities.items():
            if len(file_hotspots) > 1:
                # Increase risk for files with multiple issues
                for hotspot in file_hotspots:
                    hotspot.risk_level = 'High'  # Upgrade risk
                    prioritized.append(hotspot)
            else:
                prioritized.extend(file_hotspots)
        
        # Sort by risk level
        prioritized.sort(key=lambda x: risk_weights.get(x.risk_level, 0), reverse=True)
        
        return prioritized

    def _compile_application_map(self, repo_path: Path, file_manifest: Dict, 
                               framework_analysis: Dict, architecture_map: Dict,
                               security_insights: List[SecurityHotspot]) -> Dict[str, Any]:
        """Compile comprehensive application map."""
        
        # Calculate basic metrics
        total_files = sum(len(files) for files in file_manifest.values())
        php_files = len(file_manifest.get('php_files', []))
        
        return {
            'metadata': {
                'analyzed_at': datetime.now().isoformat(),
                'repository_path': str(repo_path),
                'total_files': total_files,
                'analysis_duration': 'completed'
            },
            'framework_analysis': framework_analysis,
            'file_manifest': {k: [str(p) for p in v] for k, v in file_manifest.items()},
            'architecture': architecture_map,
            'security_insights': [
                {
                    'file': str(hotspot.file_path.relative_to(repo_path)),
                    'line': hotspot.line_number,
                    'category': hotspot.category,
                    'risk_level': hotspot.risk_level,
                    'description': hotspot.description,
                    'context': hotspot.context
                }
                for hotspot in security_insights
            ],
            'summary': {
                'primary_framework': framework_analysis.get('primary_framework', 'generic'),
                'framework_confidence': framework_analysis.get('confidence', 0),
                'security_hotspots': len(security_insights),
                'high_risk_issues': len([h for h in security_insights if h.risk_level == 'High']),
                'architecture_complexity': self._assess_complexity(architecture_map)
            }
        }

    def _assess_complexity(self, architecture_map: Dict) -> str:
        """Assess architectural complexity."""
        complexity_score = 0
        
        # Score based on various factors
        complexity_score += len(architecture_map.get('routes', [])) // 10
        complexity_score += len(architecture_map.get('external_services', [])) * 2
        complexity_score += len(architecture_map.get('architecture_patterns', [])) * 3
        
        if complexity_score > 10:
            return "High"
        elif complexity_score > 5:
            return "Medium"
        else:
            return "Low"

    def _display_analysis_summary(self, app_map: Dict):
        """Display analysis summary in rich format."""
        summary = app_map['summary']
        security = app_map['security_insights']
        
        table = Table(title="📊 Codebase Analysis Summary", show_header=True, header_style="bold green")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Primary Framework", summary['primary_framework'])
        table.add_row("Framework Confidence", f"{summary['framework_confidence']}%")
        table.add_row("Architecture Complexity", summary['architecture_complexity'])
        table.add_row("Total Files", str(app_map['metadata']['total_files']))
        table.add_row("Security Hotspots", str(summary['security_hotspots']))
        table.add_row("High Risk Issues", str(summary['high_risk_issues']))
        
        self.console.print(Panel(table, border_style="green"))
        
        # Display security highlights
        if security:
            security_table = Table(title="🔴 Security Hotspots", show_header=True, header_style="bold red")
            security_table.add_column("File", style="cyan")
            security_table.add_column("Line", style="white")
            security_table.add_column("Category", style="yellow")
            security_table.add_column("Risk", style="red")
            
            for hotspot in security[:5]:  # Show top 5
                risk_style = "[red]" if hotspot['risk_level'] == 'High' else "[yellow]"
                security_table.add_row(
                    hotspot['file'][:30] + '...' if len(hotspot['file']) > 30 else hotspot['file'],
                    str(hotspot['line']),
                    hotspot['category'],
                    f"{risk_style}{hotspot['risk_level']}[/{risk_style}]"
                )
            
            self.console.print(Panel(security_table, border_style="red"))

    def _initialize_framework_signatures(self) -> Dict[str, FrameworkSignature]:
        """Initialize framework detection signatures."""
        return {
            'laravel': FrameworkSignature(
                name='laravel',
                confidence=95,
                files=['artisan', 'composer.json', 'config/app.php'],
                directories=['app/Http/Controllers', 'resources/views', 'database/migrations'],
                patterns={
                    '*.php': ['Illuminate\\\\', 'Laravel\\\\', 'Route::'],
                    'composer.json': ['"laravel/framework"', '"illuminate/']
                },
                metadata_patterns={}
            ),
            'wordpress': FrameworkSignature(
                name='wordpress',
                confidence=90,
                files=['wp-config.php', 'index.php', 'wp-load.php'],
                directories=['wp-content/themes', 'wp-content/plugins', 'wp-includes'],
                patterns={
                    '*.php': ['wp_', 'add_action', 'add_filter'],
                    'wp-config.php': ['DB_NAME', 'DB_USER', 'DB_PASSWORD']
                },
                metadata_patterns={}
            ),
            'symfony': FrameworkSignature(
                name='symfony',
                confidence=85,
                files=['composer.json', 'symfony.lock', 'config/services.yaml'],
                directories=['src/Controller', 'templates', 'config/packages'],
                patterns={
                    '*.php': ['Symfony\\\\', 'AbstractController'],
                    'composer.json': ['"symfony/framework-bundle"']
                },
                metadata_patterns={}
            ),
            'codeigniter': FrameworkSignature(
                name='codeigniter',
                confidence=80,
                files=['index.php', 'application/config/config.php'],
                directories=['application/controllers', 'application/models', 'application/views'],
                patterns={
                    '*.php': ['CI_Controller', '$this->load->'],
                    'config.php': ['base_url']
                },
                metadata_patterns={}
            ),
            'cakephp': FrameworkSignature(
                name='cakephp',
                confidence=75,
                files=['composer.json', 'config/app.php'],
                directories=['src/Controller', 'templates', 'config'],
                patterns={
                    '*.php': ['Cake\\\\', 'TableRegistry::'],
                    'composer.json': ['"cakephp/cakephp"']
                },
                metadata_patterns={}
            )
        }

    def _initialize_security_patterns(self) -> Dict[str, Any]:
        """Initialize security detection patterns."""
        return {
            'sql_injection': [
                r'mysql_query\s*\([^)]*\$\w+',
                r'mysqli_query\s*\([^)]*\$\w+',
                r'SELECT.*\$\w+',
                r'INSERT.*\$\w+'
            ],
            'xss': [
                r'echo\s*\$\w+',
                r'print\s*\$\w+',
                r'<\?=\s*\$\w+'
            ],
            'command_injection': [
                r'system\s*\([^)]*\$\w+',
                r'exec\s*\([^)]*\$\w+',
                r'passthru\s*\([^)]*\$\w+'
            ]
        }

# Utility function for quick analysis
def quick_analyze(repo_path: str) -> Dict[str, Any]:
    """Quick codebase analysis with default settings."""
    mapper = AdvancedCodebaseMapper()
    return mapper.analyze_application_structure(repo_path)

if __name__ == "__main__":
    # Test the codebase mapper
    mapper = AdvancedCodebaseMapper()
    
    # Test with a sample repository path
    sample_path = Path("/tmp/sample_repo")
    if sample_path.exists():
        result = mapper.analyze_application_structure(sample_path)
        print("Analysis completed successfully!")
        print(f"Framework: {result['summary']['primary_framework']}")
        print(f"Security hotspots: {result['summary']['security_hotspots']}")
    else:
        print("Sample repository path does not exist. Please update the path for testing.")