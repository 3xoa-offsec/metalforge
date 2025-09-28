#!/usr/bin/env python3
"""
METALFORGE AI Continuous Learning Demonstration
Shows how the system learns and improves from analysis results and feedback
"""

import asyncio
import os
import json
from pathlib import Path

from metalforge.core.learning_engine import ContinuousLearningEngine, LearningExample
from metalforge.core.orchestrator import AnalysisOrchestrator

async def demonstrate_continuous_learning():
    """Demonstrate continuous learning capabilities"""
    
    print("🧠 METALFORGE AI Continuous Learning Demo")
    print("=" * 50)
    
    # Initialize learning engine
    print("\n1. Initializing Continuous Learning Engine...")
    learning_engine = ContinuousLearningEngine(
        learning_dir="demo_learning",
        enable_online_learning=True
    )
    
    # Simulate analysis results
    print("\n2. Simulating Analysis Results...")
    
    mock_analysis_results = {
        "findings": [
            {
                "type": "SQL Injection",
                "code_snippet": "$query = 'SELECT * FROM users WHERE id = ' . $_GET['id'];",
                "confidence": 85,
                "severity": "Critical",
                "file": "login.php",
                "line": 42
            },
            {
                "type": "XSS",
                "code_snippet": "echo 'Hello ' . $_GET['name'];",
                "confidence": 78,
                "severity": "High", 
                "file": "welcome.php",
                "line": 15
            },
            {
                "type": "Novel Pattern",
                "code_snippet": "$obj = unserialize(base64_decode($_POST['data'])); eval($obj->code);",
                "confidence": 92,
                "severity": "Critical",
                "file": "processor.php",
                "line": 28
            }
        ]
    }
    
    print(f"   📊 Mock analysis found {len(mock_analysis_results['findings'])} vulnerabilities")
    
    # Learn from analysis results
    print("\n3. Learning from Analysis Results...")
    
    learning_results = await learning_engine.learn_from_analysis(
        mock_analysis_results,
        feedback=None
    )
    
    print(f"   🧠 Processed {learning_results.get('learning_examples', 0)} learning examples")
    print(f"   📈 Model updates: {len(learning_results.get('model_updates', {}))}")
    
    # Simulate user feedback
    print("\n4. Processing User Feedback...")
    
    user_feedback = {
        "items": [
            {
                "type": "confirm_vulnerability",
                "finding_id": "sql_injection_001",
                "confirmed": True,
                "severity_adjustment": "Critical",
                "expert_notes": "Confirmed exploitable SQL injection"
            },
            {
                "type": "report_false_positive", 
                "finding_id": "xss_002",
                "reason": "Input is properly sanitized in framework",
                "code_context": "Laravel's built-in XSS protection active"
            },
            {
                "type": "new_pattern",
                "pattern_name": "Chained Deserialization RCE",
                "code_example": "$obj = unserialize(base64_decode($_POST['data'])); eval($obj->code);",
                "vulnerability_type": "RCE",
                "severity": "Critical",
                "description": "Novel chained deserialization leading to RCE"
            }
        ]
    }
    
    feedback_results = await learning_engine.learn_from_analysis(
        mock_analysis_results,
        feedback=user_feedback
    )
    
    print(f"   ✅ Processed {len(user_feedback['items'])} feedback items")
    
    # Demonstrate false positive learning
    print("\n5. Learning from False Positives...")
    
    false_positives = [
        {
            "type": "XSS",
            "code_snippet": "echo htmlspecialchars($_GET['name']);",
            "reason": "Properly sanitized output",
            "file": "safe_output.php"
        }
    ]
    
    fp_learning = await learning_engine.learn_from_false_positives(false_positives)
    print(f"   📉 Learned from {fp_learning.get('false_positives_processed', 0)} false positives")
    print(f"   🎯 Accuracy improvement: {fp_learning.get('accuracy_improvement', {}).get('improvement', 0):.2f}%")
    
    # Demonstrate pattern adaptation
    print("\n6. Adapting to New Vulnerability Patterns...")
    
    new_vulnerabilities = [
        {
            "type": "Novel Reflection RCE",
            "code_snippet": "$class = $_GET['class']; $method = $_GET['method']; (new $class)->$method();",
            "confidence": 88,
            "severity": "Critical",
            "description": "Dynamic class instantiation with user-controlled reflection"
        }
    ]
    
    adaptation_results = await learning_engine.adapt_to_new_patterns(new_vulnerabilities)
    print(f"   🔄 Adapted to {adaptation_results.get('adapted_patterns', 0)} new patterns")
    
    # Generate learning report
    print("\n7. Generating Learning Report...")
    
    learning_report = await learning_engine.generate_learning_report()
    
    print("\n📊 Learning Report Summary:")
    summary = learning_report.get('learning_summary', {})
    print(f"   • Total Learning Examples: {summary.get('total_learning_examples', 0)}")
    print(f"   • Confirmed Vulnerabilities: {summary.get('confirmed_vulnerabilities', 0)}")
    print(f"   • False Positives Learned: {summary.get('false_positives_learned', 0)}")
    print(f"   • Model Updates: {summary.get('model_updates', 0)}")
    print(f"   • Accuracy Improvement: {summary.get('accuracy_improvement', 0):.2f}%")
    
    # Display insights
    insights = learning_report.get('learning_insights', [])
    if insights:
        print("\n💡 Key Learning Insights:")
        for insight in insights[:3]:
            print(f"   • {insight.get('description', 'Learning insight')}")
    
    # Cleanup demo files
    print("\n8. Cleaning up demo files...")
    import shutil
    demo_dir = Path("demo_learning")
    if demo_dir.exists():
        shutil.rmtree(demo_dir)
    print("   ✅ Cleanup complete")
    
    print("\n🎉 Continuous Learning Demo Complete!")
    print("\nKey Capabilities Demonstrated:")
    print("• Learning from analysis results and user feedback")
    print("• Adapting to new vulnerability patterns")
    print("• Reducing false positives through feedback")
    print("• Generating actionable learning insights")
    print("• Continuous model improvement over time")

async def demonstrate_learning_integration():
    """Demonstrate learning integration with full analysis workflow"""
    
    print("\n" + "=" * 60)
    print("🚀 METALFORGE AI Learning Integration Demo")
    print("=" * 60)
    
    # Initialize orchestrator with learning enabled
    orchestrator = AnalysisOrchestrator(
        api_key=os.getenv('GEMINI_API_KEY'),
        enable_zero_day_detection=True,
        enable_ai_reasoning=True,
        enable_continuous_learning=True
    )
    
    print("✅ Enhanced orchestrator with learning capabilities initialized")
    print("   • Zero-Day Detection: Enabled")
    print("   • AI Reasoning: Enabled") 
    print("   • Continuous Learning: Enabled")
    print("   • Pattern Adaptation: Active")
    
    print("\n💡 In a real analysis, the system would:")
    print("   1. Analyze the target repository")
    print("   2. Learn from discovered patterns")
    print("   3. Adapt models based on findings")
    print("   4. Improve accuracy for future analyses")
    print("   5. Generate learning insights and recommendations")
    
    print("\n🔄 Continuous Learning Cycle:")
    print("   Analysis → Learning → Model Update → Improved Detection → Better Analysis")

if __name__ == "__main__":
    print("METALFORGE AI - Continuous Learning Platform")
    print("Advanced Security Research with Adaptive Intelligence")
    print()
    
    # Run demonstrations
    asyncio.run(demonstrate_continuous_learning())
    asyncio.run(demonstrate_learning_integration())