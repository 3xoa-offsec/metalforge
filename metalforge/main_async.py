"""
METALFORGE AI - Async Main Entry Point
Handles asynchronous execution of the analysis workflow
"""

import asyncio
import logging
from typing import Dict, Any

from rich.console import Console
from rich import print as rprint

from config import MetalforgeConfig
from utils.logger import setup_logging
from core.orchestrator import AnalysisOrchestrator

# Set up logging
logger = logging.getLogger(__name__)
console = Console()

async def run_analysis(config: Dict[str, Any]) -> Dict[str, Any]:
    """Run the analysis workflow asynchronously"""
    try:
        # Initialize orchestrator
        orchestrator = AnalysisOrchestrator(
            enable_zero_day_detection=config.get('zero_day_mode', False),
            enable_ai_reasoning=config.get('ai_reasoning', True),
            enable_learning=config.get('enable_learning', True)
        )
        
        # Run analysis
        results = await orchestrator.analyze_repository(
            repo_url=config['repo_url'],
            framework=config['framework'],
            focus_areas=config['focus'].split(','),
            research_mode=config['research_mode'],
            output_dir=config['output_dir']
        )
        
        return results
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}")
        raise

def run_async_analysis(config: Dict[str, Any]) -> Dict[str, Any]:
    """Entry point for running async analysis"""
    return asyncio.run(run_analysis(config))