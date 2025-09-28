#!/usr/bin/env python3
"""
METALFORGE AI Zero-Day Detection Example
Demonstrates advanced zero-day vulnerability detection capabilities
"""

import asyncio
import os
from pathlib import Path

from metalforge.core.zero_day_detector import ZeroDayDetectionEngine
from metalforge.core.reasoning_engine import ReasoningEngine
from metalforge.core.orchestrator import AnalysisOrchestrator

async def demonstrate_zero_day_detection():
    """Demonstrate zero-day detection capabilities"""
    
    print("🎯 METALFORGE AI Zero-Day Detection Demo")
    print("=" * 50)
    
    # Configuration
    config = {
        'api_key': os.getenv('GEMINI_API_KEY'),
        'enable_ai_reasoning': True,
        'confidence_threshold': 0.7
    }
    
    if not config['api_key']:
        print("⚠️  Warning: No GEMINI_API_KEY found, using fallback analysis")
    
    # Initialize zero-day detection engine
    print("\n1. Initializing Zero-Day Detection Engine...")
    zero_day_engine = ZeroDayDetectionEngine(config)
    
    # Create sample vulnerable code for demonstration
    print("\n2. Creating sample code with potential zero-day patterns...")
    
    sample_code_dir = Path("sample_vulnerable_code")
    sample_code_dir.mkdir(exist_ok=True)
    
    # Novel vulnerability pattern: Chained deserialization with dynamic evaluation
    novel_vuln_code = """<?php
// Novel vulnerability: Chained deserialization with dynamic class loading
class DynamicLoader {
    private $className;
    private $methodName;
    private $parameters;
    
    public function __construct($class, $method, $params) {
        $this->className = $class;
        $this->methodName = $method;
        $this->parameters = $params;
    }
    
    public function __destruct() {
        // Novel pattern: Dynamic class instantiation with user-controlled data
        if (class_exists($this->className)) {
            $instance = new $this->className();
            if (method_exists($instance, $this->methodName)) {
                call_user_func_array([$instance, $this->methodName], $this->parameters);
            }
        }
    }
}

// Vulnerable endpoint
if (isset($_GET['payload'])) {
    $encoded_payload = $_GET['payload'];
    $decoded = base64_decode($encoded_payload);
    
    // Novel vulnerability: Unserialize with dynamic class loading
    $loader = unserialize($decoded);
    
    // Additional novel pattern: Reflection-based execution
    if (isset($_GET['reflect'])) {
        $reflection = new ReflectionClass($_GET['reflect']);
        $method = $reflection->getMethod($_GET['method']);
        $method->invoke($reflection->newInstance(), $_GET['args']);
    }
}
?>"""
    
    # Write sample vulnerable code
    (sample_code_dir / "novel_vulnerability.php").write_text(novel_vuln_code)
    
    # Standard vulnerability for comparison
    standard_vuln_code = """<?php
// Standard SQL injection vulnerability
$user_id = $_GET['id'];
$query = "SELECT * FROM users WHERE id = " . $user_id;
$result = mysql_query($query);

// Standard XSS vulnerability
echo "Hello " . $_GET['name'];
?>"""
    
    (sample_code_dir / "standard_vulnerability.php").write_text(standard_vuln_code)
    
    print(f"   ✅ Created sample code in {sample_code_dir}")
    
    # Run zero-day detection
    print("\n3. Running Zero-Day Detection Analysis...")
    
    analysis_context = {
        'framework': 'generic',
        'focus_areas': ['rce', 'deserialization', 'reflection'],
        'confidence_threshold': 70,
        'max_files': 100
    }
    
    try:
        zero_day_candidates = await zero_day_engine.detect_zero_days(
            str(sample_code_dir), 
            analysis_context
        )
        
        print(f"   🎯 Found {len(zero_day_candidates)} potential zero-day candidates")
        
        # Display results
        if zero_day_candidates:
            print("\n4. Zero-Day Detection Results:")
            print("-" * 40)
            
            for i, candidate in enumerate(zero_day_candidates, 1):
                print(f"\n   Candidate #{i}:")
                print(f"   • ID: {candidate.vulnerability_id}")
                print(f"   • Type: {candidate.vulnerability_type}")
                print(f"   • Confidence: {candidate.confidence_score:.2f}")
                print(f"   • Novelty Score: {candidate.novelty_score:.2f}")
                print(f"   • Severity: {candidate.severity_prediction}")
                print(f"   • File: {candidate.file_path}")
                print(f"   • Attack Vectors: {', '.join(candidate.attack_vectors)}")
                print(f"   • Remediation: {', '.join(candidate.remediation_suggestions[:2])}")
        else:
            print("   ℹ️  No zero-day candidates detected in sample code")
    
    except Exception as e:
        print(f"   ❌ Zero-day detection failed: {e}")
    
    # Demonstrate failure analysis
    print("\n5. Demonstrating AI Failure Analysis...")
    
    try:
        reasoning_engine = ReasoningEngine(api_key=config['api_key'])
        
        # Simulate a failure
        test_error = RuntimeError("Simulated analysis failure for demonstration")
        test_context = {
            'component': 'zero_day_detector',
            'operation': 'pattern_analysis',
            'file_count': 2
        }
        
        failure_analysis = await reasoning_engine.analyze_failure_with_ai(
            "zero_day_detection", test_error, test_context
        )
        
        print("   🤖 AI Failure Analysis Results:")
        print(f"   • Root Cause: {failure_analysis.root_cause}")
        print(f"   • Failure Type: {failure_analysis.failure_type}")
        print(f"   • Confidence: {failure_analysis.confidence:.2f}")
        print(f"   • Retry Strategy: {failure_analysis.retry_strategy}")
        print(f"   • Suggested Actions: {', '.join(failure_analysis.suggested_actions[:2])}")
        
    except Exception as e:
        print(f"   ⚠️  AI failure analysis unavailable: {e}")
    
    # Cleanup
    print("\n6. Cleaning up sample files...")
    import shutil
    shutil.rmtree(sample_code_dir, ignore_errors=True)
    print("   ✅ Cleanup complete")
    
    print("\n🎉 Zero-Day Detection Demo Complete!")
    print("\nKey Features Demonstrated:")
    print("• Advanced pattern recognition for novel vulnerabilities")
    print("• AI-powered confidence scoring and risk assessment")
    print("• Intelligent failure analysis with actionable insights")
    print("• Comprehensive reporting with remediation suggestions")

async def demonstrate_full_workflow():
    """Demonstrate full workflow with zero-day detection"""
    
    print("\n" + "=" * 60)
    print("🚀 METALFORGE AI Full Workflow with Zero-Day Detection")
    print("=" * 60)
    
    # Initialize orchestrator with zero-day detection
    orchestrator = AnalysisOrchestrator(
        api_key=os.getenv('GEMINI_API_KEY'),
        enable_zero_day_detection=True,
        enable_ai_reasoning=True
    )
    
    print("✅ Enhanced orchestrator initialized")
    print("   • Zero-Day Detection: Enabled")
    print("   • AI Reasoning: Enabled")
    print("   • Advanced Pattern Recognition: Active")
    
    # Note: In a real scenario, you would analyze an actual repository
    print("\n💡 To analyze a real repository, use:")
    print("   metalforge --repo-url https://github.com/user/repo --zero-day-mode --ai-reasoning")

if __name__ == "__main__":
    print("METALFORGE AI - Zero-Day Detection Platform")
    print("Advanced Security Research and Vulnerability Discovery")
    print()
    
    # Run demonstrations
    asyncio.run(demonstrate_zero_day_detection())
    asyncio.run(demonstrate_full_workflow())