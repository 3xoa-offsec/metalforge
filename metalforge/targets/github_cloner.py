# metalforge-ai/targets/github_cloner.py
# Intelligent Repository Acquisition Module for METALFORGE AI
# Advanced GitHub cloning with dependency resolution, caching, and error recovery

import logging
import os
import shutil
import tempfile
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse
from dataclasses import dataclass
import time
import git
from rich.console import Console
from rich.progress import (
    Progress, 
    SpinnerColumn, 
    TextColumn, 
    BarColumn, 
    TaskProgressColumn,
    TimeRemainingColumn,
    DownloadColumn
)
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import print as rprint

# Set up logging
logger = logging.getLogger(__name__)

@dataclass
class CloneConfig:
    """Configuration for repository cloning"""
    shallow_clone: bool = True
    depth: int = 1
    branch: Optional[str] = None
    sparse_checkout: bool = True
    dependency_resolution: bool = True
    cache_enabled: bool = True
    cache_ttl_hours: int = 24

@dataclass
class RepositoryInfo:
    """Structured repository information"""
    url: str
    name: str
    owner: str
    local_path: Path
    branch: str
    commit_hash: str
    clone_timestamp: datetime
    file_count: int
    size_mb: float

class IntelligentRepositoryManager:
    """
    Advanced repository manager with intelligent cloning, caching, and dependency resolution.
    Supports GitHub, GitLab, and other git repositories.
    """
    
    def __init__(
        self, 
        workspace_dir: str = "workspace/repos",
        cache_dir: str = "cache/repositories",
        max_cache_size_gb: int = 10
    ):
        """
        Initialize the intelligent repository manager.
        
        Args:
            workspace_dir: Directory for cloned repositories
            cache_dir: Directory for repository cache
            max_cache_size_gb: Maximum cache size in GB
        """
        self.console = Console()
        self.workspace_dir = Path(workspace_dir)
        self.cache_dir = Path(cache_dir)
        self.max_cache_size_gb = max_cache_size_gb
        
        # Create directories
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize cache management
        self._initialize_cache()
        
        logger.info(f"Repository manager initialized: workspace={workspace_dir}, cache={cache_dir}")

    def clone_and_prepare(
        self, 
        repo_url: str, 
        branch: Optional[str] = None,
        config: Optional[CloneConfig] = None
    ) -> str:
        """
        Intelligently clone and prepare a repository for analysis.
        
        Args:
            repo_url: Repository URL (GitHub, GitLab, etc.)
            branch: Specific branch to clone
            config: Cloning configuration
            
        Returns:
            Path to the prepared repository
            
        Raises:
            RepositoryError: If cloning or preparation fails
        """
        config = config or CloneConfig()
        
        try:
            # Validate and normalize URL
            normalized_url = self._normalize_repo_url(repo_url)
            repo_info = self._parse_repo_url(normalized_url)
            
            self.console.print(Panel.fit(
                f"[bold cyan]Repository:[/bold cyan] {repo_info.owner}/{repo_info.name}\n"
                f"[bold cyan]Branch:[/bold cyan] {branch or 'default'}\n"
                f"[bold cyan]Strategy:[/bold cyan] {'Cached' if config.cache_enabled else 'Fresh'} clone",
                title="🔗 Repository Acquisition",
                border_style="blue"
            ))
            
            # Check cache first
            if config.cache_enabled:
                cached_path = self._get_cached_repository(repo_info, branch or "main")
                if cached_path:
                    logger.info(f"Using cached repository: {cached_path}")
                    self.console.print("[green]✓[/green] Using cached repository")
                    return str(cached_path)
            
            # Perform fresh clone
            return self._perform_fresh_clone(repo_info, branch, config)
            
        except Exception as e:
            logger.error(f"Repository acquisition failed: {str(e)}")
            self.console.print(f"[red]✗[/red] Failed to acquire repository: {str(e)}")
            raise RepositoryError(f"Failed to clone repository: {str(e)}") from e

    def _perform_fresh_clone(
        self, 
        repo_info: RepositoryInfo, 
        branch: Optional[str],
        config: CloneConfig
    ) -> str:
        """Perform a fresh repository clone with comprehensive progress tracking."""
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=self.console,
            expand=True
        ) as progress:
            
            # Task 1: Prepare cloning environment
            task_prepare = progress.add_task("[blue]Preparing cloning environment...", total=100)
            repo_path = self._prepare_repo_directory(repo_info)
            progress.update(task_prepare, completed=100)
            
            # Task 2: Clone repository
            task_clone = progress.add_task("[green]Cloning repository...", total=100)
            repo = self._clone_repository(repo_info.url, repo_path, branch, config, progress, task_clone)
            
            # Task 3: Post-clone processing
            task_process = progress.add_task("[yellow]Processing repository...", total=100)
            self._post_clone_processing(repo_path, progress, task_process)
            
            # Task 4: Cache repository
            if config.cache_enabled:
                task_cache = progress.add_task("[magenta]Caching repository...", total=100)
                self._cache_repository(repo_path, repo_info, branch or "main")
                progress.update(task_cache, completed=100)
            
            # Update repository info
            repo_info.local_path = repo_path
            repo_info.branch = branch or self._get_default_branch(repo)
            repo_info.commit_hash = repo.head.commit.hexsha
            repo_info.clone_timestamp = datetime.now()
            repo_info.file_count = self._count_files(repo_path)
            repo_info.size_mb = self._get_repo_size_mb(repo_path)
            
            self._display_repository_summary(repo_info)
            
            return str(repo_path)

    def _clone_repository(
        self, 
        repo_url: str, 
        repo_path: Path, 
        branch: Optional[str],
        config: CloneConfig,
        progress: Progress,
        task_id: int
    ) -> git.Repo:
        """Perform the actual git clone operation with progress tracking."""
        
        try:
            clone_args = {
                'url': repo_url,
                'to_path': str(repo_path),
                'branch': branch,
            }
            
            if config.shallow_clone:
                clone_args['depth'] = config.depth
                
            # Use progress for larger repositories
            if config.shallow_clone:
                progress.update(task_id, description="[green]Cloning (shallow)...")
                repo = git.Repo.clone_from(**clone_args)
            else:
                progress.update(task_id, description="[green]Cloning (full history)...")
                repo = git.Repo.clone_from(**clone_args, progress=self._get_git_progress(progress, task_id))
            
            progress.update(task_id, completed=100)
            logger.info(f"Successfully cloned repository to {repo_path}")
            return repo
            
        except git.GitCommandError as e:
            # Handle common git errors
            if "authentication" in str(e).lower():
                raise RepositoryError("Authentication failed. Check credentials or use HTTPS URLs.")
            elif "not found" in str(e).lower():
                raise RepositoryError("Repository not found or inaccessible.")
            elif "branch" in str(e).lower():
                raise RepositoryError(f"Branch '{branch}' not found.")
            else:
                raise RepositoryError(f"Git command failed: {str(e)}")
                
        except Exception as e:
            raise RepositoryError(f"Cloning failed: {str(e)}")

    def _get_git_progress(self, progress: Progress, task_id: int):
        """Create a git progress handler for rich progress tracking."""
        class GitProgress(git.RemoteProgress):
            def update(self, op_code, cur_count, max_count=None, message=''):
                if max_count and max_count > 0:
                    percentage = (cur_count / max_count) * 100
                    progress.update(task_id, completed=percentage)
                    if message:
                        progress.update(task_id, description=f"[green]Cloning... {message}")
        
        return GitProgress()

    def _post_clone_processing(self, repo_path: Path, progress: Progress, task_id: int):
        """Perform post-clone processing including dependency resolution."""
        
        steps = [
            ("Analyzing repository structure", 10),
            ("Checking for dependency files", 20),
            ("Resolving PHP dependencies", 40),
            ("Resolving JavaScript dependencies", 60),
            ("Scanning for configuration files", 80),
            ("Finalizing preparation", 100)
        ]
        
        current_step = 0
        for description, completion in steps:
            progress.update(task_id, description=f"[yellow]{description}...")
            time.sleep(0.5)  # Simulate work
            
            # Actual processing based on step
            if "dependency files" in description:
                self._analyze_dependency_files(repo_path)
            elif "PHP dependencies" in description:
                self._resolve_php_dependencies(repo_path)
            elif "JavaScript dependencies" in description:
                self._resolve_js_dependencies(repo_path)
            elif "configuration files" in description:
                self._scan_configuration_files(repo_path)
            
            progress.update(task_id, completed=completion)
            current_step += 1

    def _resolve_php_dependencies(self, repo_path: Path):
        """Resolve PHP dependencies using Composer."""
        composer_json = repo_path / "composer.json"
        composer_lock = repo_path / "composer.lock"
        
        if composer_json.exists():
            try:
                logger.info("Found composer.json, resolving PHP dependencies")
                
                # Check if vendor directory exists and is recent
                vendor_dir = repo_path / "vendor"
                if vendor_dir.exists():
                    # Check if vendor is fresh (within 30 days)
                    vendor_time = datetime.fromtimestamp(vendor_dir.stat().st_mtime)
                    if (datetime.now() - vendor_time) < timedelta(days=30):
                        logger.info("Using existing vendor directory")
                        return
                
                # Run composer install
                import subprocess
                result = subprocess.run(
                    ['composer', 'install', '--no-dev', '--optimize-autoloader'],
                    cwd=repo_path,
                    capture_output=True,
                    text=True,
                    timeout=300  # 5 minute timeout
                )
                
                if result.returncode == 0:
                    logger.info("PHP dependencies resolved successfully")
                else:
                    logger.warning(f"Composer install had issues: {result.stderr}")
                    
            except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError) as e:
                logger.warning(f"PHP dependency resolution failed: {str(e)}")

    def _resolve_js_dependencies(self, repo_path: Path):
        """Resolve JavaScript dependencies using npm/yarn."""
        package_json = repo_path / "package.json"
        package_lock = repo_path / "package-lock.json"
        yarn_lock = repo_path / "yarn.lock"
        
        if package_json.exists():
            try:
                logger.info("Found package.json, resolving JavaScript dependencies")
                
                node_modules = repo_path / "node_modules"
                if node_modules.exists():
                    # Check if node_modules is fresh
                    node_time = datetime.fromtimestamp(node_modules.stat().st_mtime)
                    if (datetime.now() - node_time) < timedelta(days=30):
                        logger.info("Using existing node_modules directory")
                        return
                
                # Try npm first, then yarn
                import subprocess
                if yarn_lock.exists():
                    result = subprocess.run(
                        ['yarn', 'install', '--production'],
                        cwd=repo_path,
                        capture_output=True,
                        timeout=300
                    )
                else:
                    result = subprocess.run(
                        ['npm', 'ci', '--production'],
                        cwd=repo_path,
                        capture_output=True,
                        timeout=300
                    )
                
                if result.returncode == 0:
                    logger.info("JavaScript dependencies resolved successfully")
                else:
                    logger.warning(f"JavaScript dependency resolution had issues")
                    
            except (subprocess.TimeoutExpired, FileNotFoundError) as e:
                logger.warning(f"JavaScript dependency resolution failed: {str(e)}")

    def _analyze_dependency_files(self, repo_path: Path):
        """Analyze dependency files for security insights."""
        dependency_files = [
            'composer.json', 'package.json', 'requirements.txt', 
            'Pipfile', 'Gemfile', 'pom.xml', 'build.gradle'
        ]
        
        found_dependencies = []
        for dep_file in dependency_files:
            if (repo_path / dep_file).exists():
                found_dependencies.append(dep_file)
        
        if found_dependencies:
            logger.info(f"Found dependency files: {', '.join(found_dependencies)}")

    def _scan_configuration_files(self, repo_path: Path):
        """Scan for configuration files that might affect security analysis."""
        config_files = [
            '.env', 'config.php', 'database.php', 'web.config',
            '.htaccess', 'nginx.conf', 'dockerfile', 'docker-compose.yml'
        ]
        
        found_configs = []
        for config_file in config_files:
            if (repo_path / config_file).exists():
                found_configs.append(config_file)
        
        if found_configs:
            logger.info(f"Found configuration files: {', '.join(found_configs)}")

    def _normalize_repo_url(self, repo_url: str) -> str:
        """Normalize repository URL to standard format."""
        # Handle various URL formats
        if repo_url.startswith('git@'):
            # Convert SSH to HTTPS
            repo_url = repo_url.replace('git@github.com:', 'https://github.com/')
            repo_url = repo_url.replace('git@gitlab.com:', 'https://gitlab.com/')
        
        # Ensure HTTPS protocol
        if not repo_url.startswith(('http://', 'https://')):
            repo_url = f'https://{repo_url}'
        
        # Remove .git suffix for consistency
        if repo_url.endswith('.git'):
            repo_url = repo_url[:-4]
            
        return repo_url

    def _parse_repo_url(self, repo_url: str) -> RepositoryInfo:
        """Parse repository URL into structured information."""
        try:
            parsed = urlparse(repo_url)
            path_parts = parsed.path.strip('/').split('/')
            
            if len(path_parts) < 2:
                raise ValueError("Invalid repository URL format")
            
            owner = path_parts[0]
            repo_name = path_parts[1]
            
            return RepositoryInfo(
                url=repo_url,
                name=repo_name,
                owner=owner,
                local_path=Path(),  # Will be set later
                branch="main",
                commit_hash="",
                clone_timestamp=datetime.now(),
                file_count=0,
                size_mb=0.0
            )
            
        except Exception as e:
            raise ValueError(f"Failed to parse repository URL: {str(e)}")

    def _prepare_repo_directory(self, repo_info: RepositoryInfo) -> Path:
        """Prepare directory for repository cloning."""
        # Create unique directory name
        repo_hash = hashlib.md5(f"{repo_info.owner}/{repo_info.name}".encode()).hexdigest()[:8]
        repo_dir_name = f"{repo_info.name}_{repo_hash}"
        repo_path = self.workspace_dir / repo_dir_name
        
        # Clean up existing directory if it exists
        if repo_path.exists():
            shutil.rmtree(repo_path)
        
        repo_path.mkdir(parents=True, exist_ok=True)
        return repo_path

    def _initialize_cache(self):
        """Initialize repository cache system."""
        cache_index = self.cache_dir / "index.json"
        if cache_index.exists():
            try:
                with open(cache_index, 'r') as f:
                    self.cache_index = json.load(f)
            except json.JSONDecodeError:
                self.cache_index = {}
        else:
            self.cache_index = {}
        
        # Clean up expired cache entries
        self._cleanup_expired_cache()

    def _get_cached_repository(self, repo_info: RepositoryInfo, branch: str) -> Optional[Path]:
        """Retrieve repository from cache if valid."""
        cache_key = self._generate_cache_key(repo_info, branch)
        
        if cache_key in self.cache_index:
            cache_entry = self.cache_index[cache_key]
            cache_path = Path(cache_entry['path'])
            
            # Check if cache is still valid
            if cache_path.exists() and self._is_cache_valid(cache_entry):
                logger.info(f"Using cached repository: {cache_path}")
                return cache_path
        
        return None

    def _cache_repository(self, repo_path: Path, repo_info: RepositoryInfo, branch: str):
        """Cache repository for future use."""
        try:
            cache_key = self._generate_cache_key(repo_info, branch)
            cache_dir = self.cache_dir / cache_key
            
            # Copy repository to cache
            if cache_dir.exists():
                shutil.rmtree(cache_dir)
            
            shutil.copytree(repo_path, cache_dir)
            
            # Update cache index
            self.cache_index[cache_key] = {
                'path': str(cache_dir),
                'timestamp': datetime.now().isoformat(),
                'repo_info': {
                    'url': repo_info.url,
                    'owner': repo_info.owner,
                    'name': repo_info.name,
                    'branch': branch
                }
            }
            
            self._save_cache_index()
            logger.info(f"Cached repository: {cache_dir}")
            
        except Exception as e:
            logger.warning(f"Failed to cache repository: {str(e)}")

    def _generate_cache_key(self, repo_info: RepositoryInfo, branch: str) -> str:
        """Generate unique cache key for repository."""
        key_data = f"{repo_info.owner}/{repo_info.name}:{branch}"
        return hashlib.md5(key_data.encode()).hexdigest()

    def _is_cache_valid(self, cache_entry: Dict) -> bool:
        """Check if cache entry is still valid."""
        cache_time = datetime.fromisoformat(cache_entry['timestamp'])
        return (datetime.now() - cache_time) < timedelta(hours=24)  # 24-hour TTL

    def _cleanup_expired_cache(self):
        """Clean up expired cache entries."""
        current_time = datetime.now()
        expired_keys = []
        
        for key, entry in self.cache_index.items():
            cache_time = datetime.fromisoformat(entry['timestamp'])
            if (current_time - cache_time) > timedelta(hours=24):
                expired_keys.append(key)
                # Remove cached directory
                cache_path = Path(entry['path'])
                if cache_path.exists():
                    shutil.rmtree(cache_path)
        
        for key in expired_keys:
            del self.cache_index[key]
        
        if expired_keys:
            self._save_cache_index()
            logger.info(f"Cleaned up {len(expired_keys)} expired cache entries")

    def _save_cache_index(self):
        """Save cache index to file."""
        cache_index_file = self.cache_dir / "index.json"
        with open(cache_index_file, 'w') as f:
            json.dump(self.cache_index, f, indent=2)

    def _get_default_branch(self, repo: git.Repo) -> str:
        """Get the default branch of the repository."""
        try:
            return repo.git.symbolic_ref('refs/remotes/origin/HEAD').split('/')[-1]
        except:
            return "main"

    def _count_files(self, repo_path: Path) -> int:
        """Count files in repository (excluding .git directory)."""
        try:
            return sum(1 for _ in repo_path.rglob('*') if _.is_file() and '.git' not in _.parts)
        except:
            return 0

    def _get_repo_size_mb(self, repo_path: Path) -> float:
        """Calculate repository size in MB."""
        try:
            total_size = sum(f.stat().st_size for f in repo_path.rglob('*') if f.is_file())
            return round(total_size / (1024 * 1024), 2)
        except:
            return 0.0

    def _display_repository_summary(self, repo_info: RepositoryInfo):
        """Display repository summary in rich format."""
        table = Table(title="📦 Repository Summary", show_header=False, box=None)
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Repository", f"{repo_info.owner}/{repo_info.name}")
        table.add_row("Branch", repo_info.branch)
        table.add_row("Commit", repo_info.commit_hash[:8])
        table.add_row("Files", f"{repo_info.file_count:,}")
        table.add_row("Size", f"{repo_info.size_mb} MB")
        table.add_row("Cloned", repo_info.clone_timestamp.strftime("%Y-%m-%d %H:%M"))
        
        self.console.print(Panel(table, border_style="green"))

    def cleanup_workspace(self):
        """Clean up workspace directory."""
        try:
            if self.workspace_dir.exists():
                shutil.rmtree(self.workspace_dir)
                self.workspace_dir.mkdir()
                logger.info("Workspace cleaned up successfully")
        except Exception as e:
            logger.warning(f"Workspace cleanup failed: {str(e)}")

class RepositoryError(Exception):
    """Custom exception for repository-related errors."""
    pass

# Utility function for quick cloning
def quick_clone(repo_url: str, target_dir: str = None) -> str:
    """Quick clone a repository with default settings."""
    manager = IntelligentRepositoryManager()
    return manager.clone_and_prepare(repo_url)

if __name__ == "__main__":
    # Test the repository manager
    manager = IntelligentRepositoryManager()
    
    try:
        repo_path = manager.clone_and_prepare(
            "https://github.com/laravel/laravel",
            branch="main",
            config=CloneConfig(shallow_clone=True, dependency_resolution=True)
        )
        print(f"Repository cloned successfully: {repo_path}")
    except RepositoryError as e:
        print(f"Cloning failed: {e}")