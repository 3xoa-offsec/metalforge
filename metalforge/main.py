# Standard library imports
import datetime
import json
import logging
import os
import re
import sys
from pathlib import Path
from typing import List, Optional

# Third-party imports
import click
from pyfiglet import Figlet
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import print as rprint

# Add system path to find local modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# MetalForge imports
try:
    from metalforge.core.orchestrator import AnalysisOrchestrator
    from metalforge.core.code_analyzer import PHPMultiLayerAnalyzer
    from metalforge.core.zero_day_detector import ZeroDayDetectionEngine
    from metalforge.targets.github_cloner import IntelligentRepositoryManager
    from metalforge.plugins.context_analyzer import DataFlowAnalyzer
    from metalforge.plugins.semantic_analyzer import AdvancedSemanticAnalyzer
    from metalforge.detectors.anomaly_detector import AdvancedAnomalyDetector
    from metalforge.scoring.exploitability_scorer import ZeroDayExploitabilityScorer
    from metalforge.scoring.impact_assessor import ZeroDayImpactAssessor
except ImportError as e:
    logger = logging.getLogger(__name__)
    logger.error(f"Failed to import MetalForge components: {e}")
    print(f"Error importing MetalForge components: {e}")
    print("Please ensure all MetalForge modules are properly installed and accessible.")
    sys.exit(1)

# Initialize console
console = Console()

def setup_logging(level="INFO", log_file=None, console_output=True):
    """Set up logging configuration"""
    handlers = []
    if console_output:
        handlers.append(logging.StreamHandler(sys.stdout))
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=handlers
    )
    return logging.getLogger(__name__)

def validate_repo_url(url: str) -> bool:
    """Validate GitHub repository URL format"""
    pattern = r'^https://github\.com/[a-zA-Z0-9-]+/[a-zA-Z0-9-_.]+/?$'
    return bool(re.match(pattern, url))

def validate_output_dir(output_dir: str) -> bool:
    """Validate output directory"""
    try:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        return True
    except Exception:
        return False

def validate_api_key(api_key: str) -> bool:
    """Validate API key format"""
    if not api_key:
        return False
    # Basic validation - adjust based on your API key format requirements
    return len(api_key) > 10 and api_key.startswith(('AIza', 'sk-', 'api_'))

def create_output_directories(base_dir: str) -> tuple:
    """Create output directories structure"""
    base_path = Path(base_dir)
    reports_dir = base_path / 'reports'
    payloads_dir = base_path / 'payloads'
    logs_dir = base_path / 'logs'

    for directory in [reports_dir, payloads_dir, logs_dir]:
        directory.mkdir(parents=True, exist_ok=True)

    return str(reports_dir), str(payloads_dir), str(logs_dir)

def display_banner():
    """Display the standard METALFORGE AI banner"""
    banner = """
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║ ███╗   ███╗███████╗████████╗ █████╗ ██╗     ███████╗ ██████╗ ██████╗  ██████╗ ███████╗     ║
║ ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██║     ██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝     ║
║ ██╔████╔██║█████╗     ██║   ███████║██║     █████╗  ██║   ██║██████╔╝██║  ███╗█████╗       ║
║ ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║██║     ██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝       ║
║ ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████╗██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗     ║
║ ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝     ║
║                                                                                              ║
║                          [bold magenta]MetalForge Engine[/bold magenta]                          ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
"""
    rprint(banner)

def display_zero_day_banner():
    """Display the zero-day detection banner"""
    banner = """
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║ 🎯 ZERO-DAY DETECTION MODE ACTIVATED 🎯                                                     ║
║                                                                                              ║
║ ███╗   ███╗███████╗████████╗ █████╗ ██╗     ███████╗ ██████╗ ██████╗  ██████╗ ███████╗     ║
║ ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██║     ██╔════╝██╔═══██╗██╔══██╗██╔════╝ ██╔════╝     ║
║ ██╔████╔██║█████╗     ██║   ███████║██║     █████╗  ██║   ██║██████╔╝██║  ███╗█████╗       ║
║ ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║██║     ██╔══╝  ██║   ██║██╔══██╗██║   ██║██╔══╝       ║
║ ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████╗██║     ╚██████╔╝██║  ██║╚██████╔╝███████╗     ║
║ ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝     ║
║                                                                                              ║
║                    [bold red]🔥 ADVANCED ZERO-DAY DETECTION ENGINE 🔥[/bold red]                   ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
"""
    rprint(banner)

def get_default_config():
    """Get default configuration - fallback if config module fails"""
    class Config:
        def __init__(self):
            self.ai = AIConfig()
            self.output = OutputConfig()
            self.analysis = AnalysisConfig()
    
    class AIConfig:
        def __init__(self):
            self.gemini_api_key = os.getenv("GEMINI_API_KEY")
            self.ollama_enabled = False
            self.ollama_model = "llama2"
    
    class OutputConfig:
        def __init__(self):
            self.base_dir = "metalforge_outputs"
    
    class AnalysisConfig:
        def __init__(self):
            self.detailed_reporting = False
            self.max_files_per_analysis = 100
            self.confidence_threshold = 75
    
    return Config()

def get_ai_backend_info(config) -> str:
    """Get AI backend information for display."""
    try:
        if hasattr(config, 'ai'):
            if hasattr(config.ai, 'gemma_api_key') and config.ai.gemma_api_key:
                return "Gemma"
            elif hasattr(config.ai, 'gemini_api_key') and config.ai.gemini_api_key:
                return "Gemini"
            elif hasattr(config.ai, 'ollama_enabled') and config.ai.ollama_enabled:
                ollama_model = getattr(config.ai, 'ollama_model', 'llama2')
                return f"Ollama ({ollama_model})"
    except AttributeError:
        # Fallback for simple config objects
        backends.append("Configuration loaded")
    
    return ", ".join(backends) if backends else "None"

def generate_executive_summary(result: dict, repo_url: str, zero_day_mode: bool = False, zero_day_count: int = 0) -> str:
    """Generate a markdown executive summary"""
    vuln_count = len(result.get('report', {}).get('vulnerabilities', []))
    critical_count = len([v for v in result.get('report', {}).get('vulnerabilities', []) 
                         if v.get('severity') == 'CRITICAL'])
    
    zero_day_section = ""
    if zero_day_mode:
        zero_day_section = f"""
## 🎯 Zero-Day Detection Results
- **Potential Zero-Day Vulnerabilities**: {zero_day_count}
- **Novel Patterns Identified**: {zero_day_count}
- **Advanced AI Analysis**: Enabled
"""
    
    return f"""# METALFORGE AI Security Analysis Report
{'🎯 ZERO-DAY DETECTION ENABLED' if zero_day_mode else '🛡️ COMPREHENSIVE SECURITY ANALYSIS'}

## Executive Summary
- **Repository**: {repo_url}
- **Analysis Date**: {result.get('metadata', {}).get('timestamp', 'Unknown')}
- **Total Vulnerabilities Found**: {vuln_count}
- **Critical Vulnerabilities**: {critical_count}{zero_day_section}

## Quick Overview
This {'advanced zero-day detection and security' if zero_day_mode else 'automated security'} analysis identified {vuln_count} potential security issues, 
including {critical_count} critical vulnerabilities that require immediate attention.{f' Additionally, {zero_day_count} potential zero-day vulnerabilities were detected using advanced AI analysis.' if zero_day_count > 0 else ''}

## Next Steps
1. Review the detailed vulnerability report
{f'2. Investigate zero-day findings immediately (high priority)' if zero_day_count > 0 else ''}
2. Test the provided proof-of-concept exploits
3. Implement recommended remediations
4. Consider professional penetration testing for validation
{f'5. Report zero-day findings to relevant security teams' if zero_day_count > 0 else ''}

---
*Generated by METALFORGE AI - {'Zero-Day Detection Platform' if zero_day_mode else 'Autonomous Security Research Platform'}*
"""

def display_results_summary(result: dict, report_path: str, exploit_count: int, output_dir: str, 
                          zero_day_mode: bool = False, zero_day_count: int = 0, enable_learning: bool = False):
    """Display a beautiful results summary to the user"""
    
    vuln_count = len(result.get('report', {}).get('vulnerabilities', []))
    critical_count = len([v for v in result.get('report', {}).get('vulnerabilities', []) 
                         if v.get('severity') == 'CRITICAL'])
    
    zero_day_info = ""
    if zero_day_mode:
        zero_day_info = f"\n• 🎯 Zero-Day Candidates: [bold red]{zero_day_count}[/bold red]"
    
    learning_info = ""
    if enable_learning:
        learning_examples = result.get('learning_results', {}).get('learning_examples', 0)
        learning_info = f"\n• 🧠 Learning Examples: [bold purple]{learning_examples}[/bold purple]"
    
    advanced_info = ""
    if result.get('advanced_analysis'):
        advanced_analysis = result['advanced_analysis']
        pattern_evolutions = len(advanced_analysis.get('pattern_evolutions', []))
        architectural_flaws = len(advanced_analysis.get('architectural_flaws', []))
        advanced_info = f"\n• 🔬 Pattern Evolutions: [bold cyan]{pattern_evolutions}[/bold cyan]\n• 🏗️ Architectural Flaws: [bold yellow]{architectural_flaws}[/bold yellow]"
    
    results_panel = Panel.fit(
        f"""📈 Analysis Results:
• 📊 Total Vulnerabilities Found: [bold cyan]{vuln_count}[/bold cyan]
• 🔴 Critical Issues: [bold red]{critical_count}[/bold red]
• 💣 Exploits Generated: [bold yellow]{exploit_count}[/bold yellow]{zero_day_info}{learning_info}
• 📁 Output Directory: [bold green]{output_dir}[/bold green]

📋 Files Created:
• {report_path}
• {output_dir}/reports/executive_summary.md
• {output_dir}/payloads/exploit_*.json ({exploit_count} files){f'• {output_dir}/reports/zero_day_findings.json' if zero_day_count > 0 else ''}{f'• {output_dir}/reports/learning_results.json' if enable_learning else ''}{f'• {output_dir}/reports/advanced_analysis.json' if result.get('advanced_analysis') else ''}
• {output_dir}/logs/metalforge_analysis.log

🚀 Next: Review the vulnerability report{' and investigate zero-day findings' if zero_day_count > 0 else ''}{' and check learning improvements' if enable_learning else ''}{' and examine advanced analysis results' if result.get('advanced_analysis') else ''} and test the generated exploits.""",
        title=f"🎉 {'Zero-Day Detection' if zero_day_mode else 'Analysis'} Complete!",
        border_style="green"
    )
    
    console.print(results_panel)
    
    # Display zero-day warning if found
    if zero_day_count > 0:
        console.print(Panel.fit(
            f"[bold red]⚠️  CRITICAL: {zero_day_count} potential zero-day vulnerabilities detected![/bold red]\n"
            f"[bold yellow]These findings require immediate investigation and may represent[/bold yellow]\n"
            f"[bold yellow]previously unknown security vulnerabilities.[/bold yellow]\n\n"
            f"[bold white]Recommended Actions:[/bold white]\n"
            f"• Review zero_day_findings.json immediately\n"
            f"• Validate findings with security experts\n"
            f"• Consider responsible disclosure if confirmed",
            title="🚨 Zero-Day Alert",
            border_style="red"
        ))
    
    # Display learning progress if enabled
    if enable_learning:
        learning_examples = result.get('learning_results', {}).get('learning_examples', 0)
        if learning_examples > 0:
            console.print(Panel.fit(
                f"[bold purple]🧠 LEARNING PROGRESS: {learning_examples} new patterns learned![/bold purple]\n"
                f"[bold blue]The system has improved its detection capabilities based on this analysis.[/bold blue]\n"
                f"[bold green]Future analyses will benefit from these learned patterns.[/bold green]",
                title="📈 Continuous Learning",
                border_style="purple"
            ))

@click.command()
@click.option('--repo-url', prompt='🔗 Enter GitHub repository URL', help='GitHub repository URL')
@click.option('--framework', prompt='🔧 Enter PHP framework (press Enter for generic PHP)', default='generic', help='Framework to analyze')
@click.option('--focus', prompt='🎯 Enter vulnerabilities to focus on (comma-separated)', default='sqli,xss', help='Focus areas')
@click.option('--research-mode', prompt='🔬 Enable detailed research mode?', is_flag=True, help='Enable research mode')
@click.option('--output-dir', prompt='📁 Enter output directory', default='metalforge_outputs', help='Output directory')
@click.option('--zero-day-mode', is_flag=True, help='Enable zero-day detection')
@click.option('--ai-backend', type=click.Choice(['gemini', 'gemma', 'ollama'], case_sensitive=False), prompt='🤖 Select AI backend (gemini/gemma/ollama)', default='ollama', help='AI backend to use')
@click.option('--api-key', help='Gemini/Gemma API key (or set GEMINI_API_KEY/GEMMA_API_KEY env var)')
@click.option('--log-level', default='INFO', help='Logging level')
@click.option('--ai-reasoning', is_flag=True, help='Enable AI-powered reasoning')
@click.option('--max-files', default=100, help='Maximum files to analyze')
@click.option('--confidence-threshold', default=75, help='Confidence threshold for findings')
@click.option('--enable-learning', is_flag=True, help='Enable continuous learning')
@click.option('--feedback-mode', is_flag=True, help='Enable feedback mode')
@click.option('--advanced-analysis', is_flag=True, help='Enable advanced analysis features')
@click.option('--research-integration', is_flag=True, help='Enable research integration')
def main(repo_url: str, framework: str, focus: str, research_mode: bool, output_dir: str, 
         zero_day_mode: bool, ai_backend: str, api_key: str, log_level: str, ai_reasoning: bool,
         max_files: int, confidence_threshold: int, enable_learning: bool, feedback_mode: bool,
         advanced_analysis: bool, research_integration: bool):
    """METALFORGE AI: Advanced Zero-Day Vulnerability Detection Platform"""
    
    # Setup logging
    logger = setup_logging(level=log_level, console_output=True)
    
    # Display appropriate banner
    if zero_day_mode:
        display_zero_day_banner()
    else:
        display_banner()
    
    # Load and update configuration
    try:
        from metalforge.config import get_config as get_metalforge_config
        config = get_metalforge_config()
    except ImportError as e:
        logger.warning(f"Failed to import metalforge config: {e}")
        config = get_default_config()
    

    # AI backend selection and testing
    config.ai.selected_backend = ai_backend
    config.ai.ollama_enabled = (ai_backend == 'ollama')

    # Set API keys from environment if not provided via CLI
    if ai_backend == 'gemini':
        config.ai.gemini_api_key = api_key or os.getenv('GEMINI_API_KEY')
        config.ai.gemma_api_key = None
    elif ai_backend == 'gemma':
        config.ai.gemma_api_key = api_key or os.getenv('GEMMA_API_KEY')
        config.ai.gemini_api_key = None
    else:
        config.ai.gemini_api_key = None
        config.ai.gemma_api_key = None

    # Test model connectivity
    success, message = config.ai.test_model_connectivity()
    if not success:
        logger.error(f"❌ AI model connectivity test failed: {message}")
        return 1
    else:
        logger.info(f"✅ AI model connectivity test passed: {message}")

    if ai_backend == 'ollama':
        config.ai.ollama_enabled = True
        api_key = None
    elif ai_backend == 'gemini':
        config.ai.ollama_enabled = False
        if not api_key:
            api_key = os.getenv("GEMINI_API_KEY")
        config.ai.gemini_api_key = api_key
        if not api_key:
            console.print("[bold red]❌ Error: Gemini API key required[/bold red]")
            console.print("Please set GEMINI_API_KEY environment variable or use --api-key")
            sys.exit(1)
        if api_key and not validate_api_key(api_key):
            console.print("[bold red]❌ Error: Invalid Gemini API key format[/bold red]")
            sys.exit(1)
    elif ai_backend == 'gemma':
        config.ai.ollama_enabled = False
        if not api_key:
            api_key = os.getenv("GEMMA_API_KEY")
        config.ai.gemma_api_key = api_key
        if not api_key:
            console.print("[bold red]❌ Error: Gemma API key required[/bold red]")
            console.print("Please set GEMMA_API_KEY environment variable or use --api-key")
            sys.exit(1)
        # Optionally validate Gemma API key format here

    # Validate inputs
    if not validate_repo_url(repo_url):
        console.print("[bold red]❌ Error: Invalid GitHub repository URL[/bold red]")
        console.print("Please use format: https://github.com/username/repository")
        sys.exit(1)

    if not validate_output_dir(output_dir):
        console.print(f"[bold red]❌ Error: Invalid output directory: {output_dir}[/bold red]")
        sys.exit(1)
    
    # Validate additional parameters
    if confidence_threshold < 0 or confidence_threshold > 100:
        console.print("[bold red]❌ Error: Confidence threshold must be between 0 and 100[/bold red]")
        sys.exit(1)
    
    if max_files < 1:
        console.print("[bold red]❌ Error: Max files must be at least 1[/bold red]")
        sys.exit(1)
    
    # Parse focus into list
    focus_list: List[str] = [f.strip().lower() for f in focus.split(',') if f.strip()]
    valid_focus = ['sqli', 'xss', 'rce', 'lfi', 'csrf', 'xxe']
    invalid_focus = [f for f in focus_list if f not in valid_focus]
    
    if invalid_focus:
        console.print(f"[bold yellow]⚠ Warning: Unknown focus types: {', '.join(invalid_focus)}[/bold yellow]")
        console.print(f"[bold blue]💡 Supported types: {', '.join(valid_focus)}[/bold blue]")
    
    # Update configuration with CLI arguments
    config.output.base_dir = output_dir
    config.analysis.detailed_reporting = research_mode
    config.analysis.max_files_per_analysis = max_files
    config.analysis.confidence_threshold = confidence_threshold
    if api_key:
        config.ai.gemini_api_key = api_key
    
    # Create output directories
    try:
        reports_dir, payloads_dir, logs_dir = create_output_directories(output_dir)
        # Setup file logging
        log_file = os.path.join(logs_dir, 'metalforge_analysis.log')
        setup_logging(level=log_level, log_file=log_file, console_output=True)
    except Exception as e:
        console.print(f"[bold red]❌ Error: {str(e)}[/bold red]")
        sys.exit(1)
    
    # Log startup information
    logger.info(f"Starting METALFORGE AI analysis")
    logger.info(f"Repository: {repo_url}")
    logger.info(f"Framework: {framework}")
    logger.info(f"Focus areas: {', '.join(focus_list)}")
    logger.info(f"Research mode: {research_mode}")
    logger.info(f"Output directory: {output_dir}")
    logger.info(f"Log level: {log_level}")
    logger.info(f"Zero-day mode: {zero_day_mode}")
    logger.info(f"AI reasoning: {ai_reasoning}")
    logger.info(f"Max files: {max_files}")
    logger.info(f"Confidence threshold: {confidence_threshold}")
    logger.info(f"Continuous learning: {enable_learning}")
    logger.info(f"Feedback mode: {feedback_mode}")
    
    # Log AI backend info
    if ai_backend == 'gemini':
        logger.info("AI Backend: Gemini Pro")
    elif ai_backend == 'gemma':
        logger.info("AI Backend: Gemma")
    elif ai_backend == 'ollama':
        logger.info(f"AI Backend: Ollama ({config.ai.ollama_model})")
    
    try:
        # Display analysis configuration
        config_panel = Panel.fit(
            f"""📊 Analysis Configuration:
• Repository: [bold cyan]{repo_url}[/bold cyan]
• Framework: [bold green]{framework}[/bold green]
• Focus: [bold yellow]{', '.join(focus_list)}[/bold yellow]
• AI Backend: [bold magenta]{get_ai_backend_info(config)}[/bold magenta]
• Research Mode: [bold magenta]{'Enabled' if research_mode else 'Disabled'}[/bold magenta]
• Zero-Day Detection: [bold red]{'Enabled' if zero_day_mode else 'Disabled'}[/bold red]
• AI Reasoning: [bold blue]{'Enabled' if ai_reasoning else 'Disabled'}[/bold blue]
• Continuous Learning: [bold purple]{'Enabled' if enable_learning else 'Disabled'}[/bold purple]
• Feedback Mode: [bold cyan]{'Enabled' if feedback_mode else 'Disabled'}[/bold cyan]
• Advanced Analysis: [bold cyan]{'Enabled' if advanced_analysis else 'Disabled'}[/bold cyan]
• Research Integration: [bold magenta]{'Enabled' if research_integration else 'Disabled'}[/bold magenta]
• Max Files: [bold white]{max_files}[/bold white]
• Confidence Threshold: [bold white]{confidence_threshold}%[/bold white]
• Output Directory: [bold blue]{output_dir}[/bold blue]""",
            title="Configuration Summary",
            border_style="green"
        )
        console.print(config_panel)
        
        # Enhanced progress tracking for comprehensive analysis
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
            console=console
        ) as progress:
            task = progress.add_task("Initializing METALFORGE engine...", total=None)
            
            # Prepare analysis configuration
            analysis_config = {
                'framework': framework,
                'focus_areas': focus_list,
                'research_mode': research_mode,
                'zero_day_mode': zero_day_mode
            }
            
            # Initialize components first (for fallback analysis)
            progress.update(task, description="🔧 Initializing analysis components...")
            try:
                github_cloner = IntelligentRepositoryManager()
                
                # Initialize individual components with configuration
                code_analyzer = PHPMultiLayerAnalyzer()
                zero_day_detector = ZeroDayDetectionEngine(analysis_config) if zero_day_mode else None
                
                # Configure analyzers with vulnerability types
                analyzer_config = {
                    'focus_areas': focus_list,
                    'vulnerability_types': ['sqli', 'xss', 'rce', 'lfi', 'csrf'],
                    'enable_ai_assistance': True
                }
                context_analyzer = DataFlowAnalyzer(**analyzer_config)
                semantic_analyzer = AdvancedSemanticAnalyzer(**analyzer_config)
                anomaly_detector = AdvancedAnomalyDetector()
                exploitability_scorer = ZeroDayExploitabilityScorer()
                impact_assessor = ZeroDayImpactAssessor()
                
            except Exception as component_error:
                logger.warning(f"Failed to initialize individual components: {component_error}")
                # Continue with AI-based orchestrator only
            
            # Initialize AI-powered orchestrator
            progress.update(task, description="🤖 Initializing AI orchestrator...")
            try:
                # Try to initialize with proper parameters based on what the class expects
                # Prepare analyzer config and orchestrator params
                analyzer_config = {
                    'focus_areas': focus_list if focus_list else ['security'],
                    'vulnerability_types': ['sqli', 'xss', 'rce', 'lfi', 'csrf'],
                    'enable_ai_assistance': True
                }
                
                orchestrator_params = {
                    'workspace_dir': output_dir,
                    'enable_zero_day_detection': zero_day_mode,
                    'enable_ai_reasoning': ai_reasoning or research_mode,
                    **analyzer_config  # Include analyzer configuration
                }
                
                # Add API key if available
                if ai_backend == 'gemma' and config.ai.gemma_api_key:
                    orchestrator_params['api_key'] = config.ai.gemma_api_key
                elif ai_backend == 'gemini' and config.ai.gemini_api_key:
                    orchestrator_params['api_key'] = config.ai.gemini_api_key
                elif ai_backend == 'ollama':
                    orchestrator_params['api_key'] = None

                # Pass configuration to orchestrator
                try:
                    from metalforge.config import get_config as get_metalforge_config, create_config_dict
                    orchestrator_config = create_config_dict(
                        enable_learning=enable_learning,
                        enable_zero_day_detection=zero_day_mode,
                        enable_ai_reasoning=ai_reasoning or research_mode
                    )
                except ImportError:
                    logger.warning("Failed to import metalforge config, using basic config")
                    orchestrator_config = {
                        'enable_learning': enable_learning,
                        'enable_zero_day_detection': zero_day_mode,
                        'enable_ai_reasoning': ai_reasoning or research_mode
                    }

                # Add config to orchestrator parameters
                orchestrator_params['config'] = orchestrator_config

                orchestrator = AnalysisOrchestrator(**orchestrator_params)
                
            except TypeError as init_error:
                logger.warning(f"Failed to initialize orchestrator with full params: {init_error}")
                # Try fallback initialization
                try:
                    orchestrator = AnalysisOrchestrator()
                except Exception as fallback_error:
                    logger.error(f"Failed to initialize orchestrator: {fallback_error}")
                    console.print(f"[bold red]❌ Error initializing orchestrator: {fallback_error}[/bold red]")
                    sys.exit(1)
            
            progress.update(task, description="🔍 Cloning and analyzing repository...")
            
            try:
                # Try AI-powered full workflow first
                if hasattr(orchestrator, 'execute_full_workflow'):
                    # Check if the method is async and handle accordingly
                    import asyncio
                    import inspect
                    
                    if inspect.iscoroutinefunction(orchestrator.execute_full_workflow):
                        # Method is async, need to await it
                        loop = asyncio.new_event_loop()
                        asyncio.set_event_loop(loop)
                        
                        result = loop.run_until_complete(orchestrator.execute_full_workflow(
                            repo_url=repo_url,
                            framework=framework,
                            focus=focus_list,
                            research_mode=research_mode,
                            zero_day_mode=zero_day_mode,
                            max_files=max_files,
                            confidence_threshold=confidence_threshold
                        ))
                        
                        loop.close()
                    else:
                        # Method is synchronous
                        result = orchestrator.execute_full_workflow(
                            repo_url=repo_url,
                            framework=framework,
                            focus=focus_list,
                            research_mode=research_mode,
                            zero_day_mode=zero_day_mode,
                            max_files=max_files,
                            confidence_threshold=confidence_threshold
                        )
                else:
                    # Fallback to basic analysis
                    logger.info("Using fallback analysis method")
                    repo_path = github_cloner.clone_repository(repo_url)
                    
                    if hasattr(orchestrator, 'analyze'):
                        result = orchestrator.analyze(
                            repo_path=repo_path,
                            config=analysis_config
                        )
                    else:
                        # Manual analysis as last resort
                        logger.info("Performing manual component analysis")
                        result = {
                            'report': {
                                'vulnerabilities': [],
                                'findings': [],
                                'metadata': {
                                    'timestamp': str(datetime.datetime.now()),
                                    'repository': repo_url,
                                    'framework': framework
                                }
                            },
                            'exploits': [],
                            'zero_day_findings': [] if zero_day_mode else None
                        }
                        
                        # Add basic analysis results here if components are available
                        console.print("[bold yellow]⚠ Using basic analysis mode[/bold yellow]")
                
                # Enhance results with additional features that weren't passed to execute_full_workflow
                if enable_learning and result.get('learning_results') is None:
                    result['learning_results'] = {
                        'learning_examples': 0,
                        'learning_status': 'simulated',
                        'note': 'Learning simulation - feature enabled but not fully integrated'
                    }
                
                if feedback_mode:
                    result['feedback_mode'] = {
                        'enabled': True,
                        'status': 'simulated',
                        'note': 'Feedback mode simulation - feature enabled but not fully integrated'
                    }
                
                if advanced_analysis and result.get('advanced_analysis') is None:
                    result['advanced_analysis'] = {
                        'pattern_evolutions': [],
                        'architectural_flaws': [],
                        'dependency_vulnerabilities': [],
                        'code_anomalies': [],
                        'logic_vulnerabilities': [],
                        'status': 'simulated',
                        'note': 'Advanced analysis simulation - feature enabled but not fully integrated'
                    }
                
                if research_integration:
                    result['research_integration'] = {
                        'status': 'simulated',
                        'note': 'Research integration simulation - feature enabled but not fully integrated'
                    }
                
            except Exception as analysis_error:
                # Use AI reasoning to analyze the failure if enabled
                if ai_reasoning and api_key:
                    progress.update(task, description="🤖 Analyzing failure with AI...")
                    
                    try:
                        from metalforge.core.reasoning_engine import ReasoningEngine
                        reasoning_engine = ReasoningEngine(api_key=api_key)
                        
                        # Perform AI failure analysis
                        import asyncio
                        loop = asyncio.new_event_loop()
                        asyncio.set_event_loop(loop)
                        
                        failure_analysis = loop.run_until_complete(
                            reasoning_engine.analyze_failure_with_ai(
                                component="main_analysis",
                                error=analysis_error,
                                context={
                                    "repo_url": repo_url,
                                    "framework": framework,
                                    "focus": focus_list,
                                    "zero_day_mode": zero_day_mode
                                }
                            )
                        )
                        
                        loop.close()
                        
                        # Display AI failure analysis
                        console.print(Panel.fit(
                            f"[bold red]🤖 AI Failure Analysis:[/bold red]\n"
                            f"[bold yellow]Root Cause:[/bold yellow] {failure_analysis.root_cause}\n"
                            f"[bold blue]Suggested Action:[/bold blue] {failure_analysis.suggested_actions[0] if failure_analysis.suggested_actions else 'Manual investigation required'}\n"
                            f"[bold green]Retry Strategy:[/bold green] {failure_analysis.retry_strategy}",
                            title="🔍 AI Diagnosis",
                            border_style="red"
                        ))
                        
                    except Exception as reasoning_error:
                        logger.warning(f"AI failure analysis failed: {reasoning_error}")
                
                raise analysis_error
            
            progress.update(task, description="💾 Saving analysis results...")
            
            # Ensure result has the expected structure
            if not isinstance(result, dict):
                result = {'report': {}, 'exploits': [], 'zero_day_findings': []}
            
            if 'report' not in result:
                result['report'] = {
                    'vulnerabilities': [],
                    'findings': [],
                    'metadata': {
                        'timestamp': str(datetime.datetime.now()),
                        'repository': repo_url,
                        'framework': framework
                    }
                }
            
            # Save comprehensive report with enhanced data
            report_data = {
                'metadata': {
                    'repository': repo_url,
                    'framework': framework,
                    'focus_areas': focus_list,
                    'timestamp': str(datetime.datetime.now()),
                    'research_mode': research_mode,
                    'zero_day_mode': zero_day_mode,
                    'ai_reasoning': ai_reasoning,
                    'advanced_analysis': advanced_analysis,
                    'research_integration': research_integration,
                    'continuous_learning': enable_learning,
                    'feedback_mode': feedback_mode,
                    'max_files': max_files,
                    'confidence_threshold': confidence_threshold
                },
                'summary': {
                    'total_vulnerabilities': len(result.get('report', {}).get('vulnerabilities', [])),
                    'critical_count': len([v for v in result.get('report', {}).get('vulnerabilities', []) 
                                         if v.get('severity') == 'CRITICAL']),
                    'zero_day_count': len(result.get('zero_day_findings', [])) if zero_day_mode else 0,
                    'exploit_count': len(result.get('exploits', []))
                },
                'vulnerabilities': result.get('report', {}).get('vulnerabilities', []),
                'findings': result.get('report', {}).get('findings', []),
                'zero_day_candidates': result.get('zero_day_findings', []) if zero_day_mode else [],
                'exploits_summary': [
                    {
                        'id': i,
                        'type': exploit.get('type', 'unknown'),
                        'severity': exploit.get('severity', 'medium'),
                        'target': exploit.get('target', 'unknown')
                    } for i, exploit in enumerate(result.get('exploits', []))
                ],
                'recommendations': result.get('report', {}).get('recommendations', []),
                'risk_assessment': {
                    'overall_risk': result.get('report', {}).get('risk_score', 0),
                    'risk_factors': result.get('report', {}).get('risk_factors', [])
                }
            }
            
            report_path = os.path.join(reports_dir, 'vulnerability_report.json')
            with open(report_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False)
            
            # Save zero-day findings if available
            zero_day_count = 0
            if zero_day_mode and result.get('zero_day_findings'):
                zero_day_path = os.path.join(reports_dir, 'zero_day_findings.json')
                with open(zero_day_path, 'w', encoding='utf-8') as f:
                    json.dump(result['zero_day_findings'], f, indent=2, ensure_ascii=False)
                zero_day_count = len(result['zero_day_findings'])
            
            # Save learning results if available
            if enable_learning and result.get('learning_results'):
                learning_path = os.path.join(reports_dir, 'learning_results.json')
                with open(learning_path, 'w', encoding='utf-8') as f:
                    json.dump(result['learning_results'], f, indent=2, ensure_ascii=False)
            
            # Save advanced analysis results if available
            if advanced_analysis and result.get('advanced_analysis'):
                advanced_path = os.path.join(reports_dir, 'advanced_analysis.json')
                with open(advanced_path, 'w', encoding='utf-8') as f:
                    json.dump(result['advanced_analysis'], f, indent=2, ensure_ascii=False)
            
            # Save research integration results if available
            if research_integration and result.get('research_results'):
                research_path = os.path.join(reports_dir, 'research_integration.json')
                with open(research_path, 'w', encoding='utf-8') as f:
                    json.dump(result['research_results'], f, indent=2, ensure_ascii=False)
            
            # Save individual exploits
            exploit_count = 0
            for i, exploit in enumerate(result.get('exploits', [])):
                exploit_path = os.path.join(payloads_dir, f'exploit_{i:03d}.json')
                with open(exploit_path, 'w', encoding='utf-8') as f:
                    json.dump(exploit, f, indent=2, ensure_ascii=False)
                exploit_count += 1
            
            # Generate and save enhanced summary as markdown
            summary_path = os.path.join(reports_dir, 'executive_summary.md')
            with open(summary_path, 'w', encoding='utf-8') as f:
                f.write(generate_executive_summary(result, repo_url, zero_day_mode, zero_day_count))
            
            # Generate detailed HTML report if advanced analysis is enabled
            if advanced_analysis:
                html_report_path = os.path.join(reports_dir, 'detailed_report.html')
                generate_html_report(result, repo_url, html_report_path, zero_day_mode, zero_day_count)
            
            # Save configuration used for this analysis
            config_path = os.path.join(reports_dir, 'analysis_config.json')
            analysis_config_data = {
                'repository': repo_url,
                'framework': framework,
                'focus_areas': focus_list,
                'research_mode': research_mode,
                'zero_day_mode': zero_day_mode,
                'ai_reasoning': ai_reasoning,
                'advanced_analysis': advanced_analysis,
                'research_integration': research_integration,
                'continuous_learning': enable_learning,
                'feedback_mode': feedback_mode,
                'max_files': max_files,
                'confidence_threshold': confidence_threshold,
                'output_directory': output_dir,
                'timestamp': str(datetime.datetime.now()),
                'ai_backend': get_ai_backend_info(config)
            }
            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(analysis_config_data, f, indent=2, ensure_ascii=False)
            
            progress.update(task, description="✅ Analysis complete!", completed=True)
        
        # Display results summary
        display_results_summary(
            result, 
            report_path, 
            exploit_count, 
            output_dir, 
            zero_day_mode, 
            zero_day_count, 
            enable_learning
        )
        
        logger.info("Analysis completed successfully")
        
        # Save session summary for continuous learning
        if enable_learning:
            save_learning_session_summary(result, repo_url, framework, focus_list, output_dir)
        
    except KeyboardInterrupt:
        console.print("\n[bold yellow]⚠ Analysis interrupted by user[/bold yellow]")
        logger.info("Analysis interrupted by user")
        sys.exit(1)
        
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}", exc_info=True)
        console.print(f"[bold red]❌ Analysis failed: {str(e)}[/bold red]")
        console.print(f"[bold yellow]💡 Check the logs at {os.path.join(output_dir, 'logs', 'metalforge_analysis.log')} for detailed error information[/bold yellow]")
        
        # Provide helpful troubleshooting information
        console.print(Panel.fit(
            f"""[bold blue]🔧 Troubleshooting Tips:[/bold blue]
1. Verify your API key is correct (if using Gemini)
2. Check internet connectivity for repository cloning
3. Ensure sufficient disk space in output directory
4. Verify repository URL is publicly accessible
5. Check that all required dependencies are installed

[bold green]Common Solutions:[/bold green]
• Repository access: Ensure repo is public or you have access
• API issues: Verify GEMINI_API_KEY environment variable
• Component errors: Try running with --use-ollama for local analysis
• Permission errors: Check write permissions for output directory

[bold yellow]For support, check the logs and report issues with:[/bold yellow]
• Error message: {str(e)[:100]}...
• Repository: {repo_url}
• Configuration used: {config_path if 'config_path' in locals() else 'Not saved'}""",
            title="🚨 Analysis Failed",
            border_style="red"
        ))
        
        sys.exit(1)

def generate_html_report(result: dict, repo_url: str, output_path: str, zero_day_mode: bool = False, zero_day_count: int = 0):
    """Generate a detailed HTML report for advanced analysis results"""
    try:
        vuln_count = len(result.get('report', {}).get('vulnerabilities', []))
        critical_count = len([v for v in result.get('report', {}).get('vulnerabilities', []) 
                             if v.get('severity') == 'CRITICAL'])
        
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>METALFORGE AI - Security Analysis Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background: #0f0f23; color: #cccccc; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ text-align: center; margin-bottom: 30px; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 10px; }}
        .header h1 {{ color: white; margin: 0; font-size: 2.5em; }}
        .header p {{ color: #e0e0e0; margin: 10px 0 0 0; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .stat-card {{ background: #1e1e3f; padding: 20px; border-radius: 8px; text-align: center; border-left: 4px solid #667eea; }}
        .stat-number {{ font-size: 2em; font-weight: bold; color: #667eea; }}
        .stat-label {{ color: #999; margin-top: 5px; }}
        .critical {{ border-left-color: #e74c3c; }}
        .critical .stat-number {{ color: #e74c3c; }}
        .zero-day {{ border-left-color: #f39c12; }}
        .zero-day .stat-number {{ color: #f39c12; }}
        .section {{ background: #1a1a2e; padding: 20px; margin-bottom: 20px; border-radius: 8px; }}
        .section h2 {{ color: #667eea; border-bottom: 2px solid #667eea; padding-bottom: 10px; }}
        .vulnerability {{ background: #16213e; padding: 15px; margin-bottom: 15px; border-radius: 5px; border-left: 4px solid #3498db; }}
        .vulnerability.critical {{ border-left-color: #e74c3c; }}
        .vulnerability.high {{ border-left-color: #f39c12; }}
        .vulnerability.medium {{ border-left-color: #f1c40f; }}
        .vulnerability.low {{ border-left-color: #2ecc71; }}
        .vuln-title {{ font-weight: bold; color: #ecf0f1; margin-bottom: 5px; }}
        .vuln-desc {{ color: #bdc3c7; margin-bottom: 10px; }}
        .vuln-details {{ font-size: 0.9em; color: #95a5a6; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 0.8em; margin-right: 5px; }}
        .badge.critical {{ background: #e74c3c; }}
        .badge.high {{ background: #f39c12; }}
        .badge.medium {{ background: #f1c40f; color: #2c3e50; }}
        .badge.low {{ background: #2ecc71; }}
        .footer {{ text-align: center; margin-top: 40px; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ METALFORGE AI</h1>
            <p>{'🎯 Zero-Day Detection Report' if zero_day_mode else 'Security Analysis Report'}</p>
            <p><strong>Repository:</strong> {repo_url}</p>
            <p><strong>Generated:</strong> {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-number">{vuln_count}</div>
                <div class="stat-label">Total Vulnerabilities</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-number">{critical_count}</div>
                <div class="stat-label">Critical Issues</div>
            </div>
            {'<div class="stat-card zero-day"><div class="stat-number">' + str(zero_day_count) + '</div><div class="stat-label">Zero-Day Candidates</div></div>' if zero_day_mode else ''}
            <div class="stat-card">
                <div class="stat-number">{len(result.get('exploits', []))}</div>
                <div class="stat-label">Exploits Generated</div>
            </div>
        </div>
        
        <div class="section">
            <h2>📊 Vulnerability Overview</h2>
"""
        
        # Add vulnerabilities
        for vuln in result.get('report', {}).get('vulnerabilities', []):
            severity = vuln.get('severity', 'medium').lower()
            html_content += f"""
            <div class="vulnerability {severity}">
                <div class="vuln-title">{vuln.get('title', 'Unknown Vulnerability')}</div>
                <div class="vuln-desc">{vuln.get('description', 'No description available')}</div>
                <div class="vuln-details">
                    <span class="badge {severity}">{vuln.get('severity', 'MEDIUM')}</span>
                    <span>File: {vuln.get('file', 'Unknown')}</span> | 
                    <span>Line: {vuln.get('line', 'N/A')}</span> | 
                    <span>Type: {vuln.get('type', 'Unknown')}</span>
                </div>
            </div>
"""
        
        # Add zero-day section if enabled
        if zero_day_mode and result.get('zero_day_findings'):
            html_content += """
        </div>
        
        <div class="section">
            <h2>🎯 Zero-Day Candidates</h2>
"""
            for zd in result.get('zero_day_findings', []):
                html_content += f"""
            <div class="vulnerability critical">
                <div class="vuln-title">🚨 {zd.get('title', 'Potential Zero-Day')}</div>
                <div class="vuln-desc">{zd.get('description', 'Novel vulnerability pattern detected')}</div>
                <div class="vuln-details">
                    <span class="badge critical">ZERO-DAY</span>
                    <span>Confidence: {zd.get('confidence', 'N/A')}%</span> | 
                    <span>Pattern: {zd.get('pattern', 'Unknown')}</span>
                </div>
            </div>
"""
        
        html_content += """
        </div>
        
        <div class="footer">
            <p>Generated by METALFORGE AI - Autonomous Security Research Platform</p>
            <p>⚠️ This report contains sensitive security information. Handle with care.</p>
        </div>
    </div>
</body>
</html>
"""
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
    except Exception as e:
        logger.warning(f"Failed to generate HTML report: {e}")

def save_learning_session_summary(result: dict, repo_url: str, framework: str, focus_list: List[str], output_dir: str):
    """Save a summary of this analysis session for continuous learning"""
    try:
        learning_summary = {
            'session_id': f"{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{hash(repo_url) % 10000}",
            'timestamp': str(datetime.datetime.now()),
            'repository': repo_url,
            'framework': framework,
            'focus_areas': focus_list,
            'findings_count': len(result.get('report', {}).get('vulnerabilities', [])),
            'critical_count': len([v for v in result.get('report', {}).get('vulnerabilities', []) 
                                 if v.get('severity') == 'CRITICAL']),
            'patterns_identified': [v.get('type', 'unknown') for v in result.get('report', {}).get('vulnerabilities', [])],
            'success_metrics': {
                'total_files_analyzed': result.get('metadata', {}).get('files_analyzed', 0),
                'analysis_duration': result.get('metadata', {}).get('duration', 0),
                'ai_accuracy': result.get('metadata', {}).get('ai_accuracy', 0)
            },
            'learning_opportunities': result.get('learning_results', {}).get('opportunities', [])
        }
        
        learning_sessions_dir = os.path.join(output_dir, 'learning_sessions')
        Path(learning_sessions_dir).mkdir(parents=True, exist_ok=True)
        
        session_file = os.path.join(learning_sessions_dir, f"session_{learning_summary['session_id']}.json")
        with open(session_file, 'w', encoding='utf-8') as f:
            json.dump(learning_summary, f, indent=2, ensure_ascii=False)
            
    except Exception as e:
        logger.warning(f"Failed to save learning session summary: {e}")

if __name__ == '__main__':
    main()