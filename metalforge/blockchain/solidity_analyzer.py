"""
METALFORGE AI Blockchain Security Analyzer
Advanced Solidity smart contract vulnerability detection with zero-day identification
"""

import logging
import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.table import Table

logger = logging.getLogger(__name__)

@dataclass
class SmartContractVulnerability:
    """Smart contract vulnerability finding"""
    vulnerability_id: str
    contract_name: str
    function_name: str
    vulnerability_type: str
    severity: str
    confidence: float
    line_number: int
    code_snippet: str
    gas_impact: str
    economic_impact: float
    exploit_scenario: str
    remediation: str

@dataclass
class DeFiRiskAssessment:
    """DeFi protocol risk assessment"""
    protocol_name: str
    total_value_locked: float
    risk_score: float
    vulnerability_count: int
    critical_vulnerabilities: int
    economic_exposure: float
    liquidity_risk: str

class SoliditySecurityAnalyzer:
    """
    Advanced Solidity smart contract security analyzer with DeFi-specific
    vulnerability detection and economic impact assessment.
    """
    
    def __init__(self):
        self.console = Console()
        self.solidity_patterns = self._initialize_solidity_patterns()
        self.defi_patterns = self._initialize_defi_patterns()
        self.gas_optimization_patterns = self._initialize_gas_patterns()
        
        logger.info("Solidity Security Analyzer initialized")

    def analyze_smart_contracts(self, repo_path: str, contract_context: Dict = None) -> Dict[str, Any]:
        """
        Comprehensive smart contract security analysis.
        
        Args:
            repo_path: Path to repository containing Solidity contracts
            contract_context: Additional context about the contracts
            
        Returns:
            Comprehensive security analysis results
        """
        logger.info("Analyzing smart contracts for vulnerabilities")
        
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console,
                expand=True
            ) as progress:
                
                # Phase 1: Contract Discovery
                task1 = progress.add_task("[blue]Phase 1: Contract discovery...", total=2)
                contracts = self._discover_solidity_contracts(repo_path, progress, task1)
                
                # Phase 2: Vulnerability Analysis
                task2 = progress.add_task("[green]Phase 2: Vulnerability analysis...", total=4)
                vulnerabilities = self._analyze_contract_vulnerabilities(contracts, progress, task2)
                
                # Phase 3: DeFi-Specific Analysis
                task3 = progress.add_task("[yellow]Phase 3: DeFi analysis...", total=3)
                defi_analysis = self._analyze_defi_vulnerabilities(contracts, progress, task3)
                
                # Phase 4: Economic Impact Assessment
                task4 = progress.add_task("[red]Phase 4: Economic assessment...", total=2)
                economic_impact = self._assess_economic_impact(vulnerabilities, contract_context, progress, task4)
                
            analysis_results = {
                'contracts_analyzed': len(contracts),
                'vulnerabilities': vulnerabilities,
                'defi_analysis': defi_analysis,
                'economic_impact': economic_impact,
                'gas_optimization_opportunities': self._identify_gas_optimizations(contracts),
                'security_score': self._calculate_security_score(vulnerabilities),
                'analysis_timestamp': datetime.now().isoformat()
            }
            
            self._display_blockchain_summary(analysis_results)
            return analysis_results
            
        except Exception as e:
            logger.error(f"Smart contract analysis failed: {e}")
            return {}

    def detect_defi_vulnerabilities(self, contracts: List[Path]) -> List[SmartContractVulnerability]:
        """
        Detect DeFi-specific vulnerabilities like flash loan attacks, MEV, etc.
        
        Args:
            contracts: List of Solidity contract files
            
        Returns:
            List of DeFi-specific vulnerabilities
        """
        logger.info("Detecting DeFi-specific vulnerabilities")
        
        vulnerabilities = []
        
        try:
            for contract_path in contracts:
                content = contract_path.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
                
                # DeFi vulnerability patterns
                defi_patterns = [
                    (r'flashLoan\s*\([^)]*\)\s*external', 'Flash Loan Reentrancy', 'Critical'),
                    (r'transfer\s*\([^)]*\)\s*;\s*require', 'Check-Effect-Interaction', 'High'),
                    (r'balanceOf\s*\([^)]*\)\s*\*\s*price', 'Price Oracle Manipulation', 'Critical'),
                    (r'block\.timestamp\s*[><=]', 'Timestamp Dependence', 'Medium'),
                    (r'tx\.origin\s*==', 'tx.origin Authentication', 'High'),
                    (r'selfdestruct\s*\(', 'Selfdestruct Vulnerability', 'Critical'),
                    (r'delegatecall\s*\(', 'Delegatecall Injection', 'Critical'),
                    (r'assembly\s*\{', 'Inline Assembly Risk', 'Medium')
                ]
                
                for line_num, line in enumerate(lines, 1):
                    for pattern, vuln_type, severity in defi_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            vulnerability = SmartContractVulnerability(
                                vulnerability_id=f"defi_{hash(f'{contract_path}{line_num}')[:8]}",
                                contract_name=contract_path.stem,
                                function_name=self._extract_function_name(lines, line_num),
                                vulnerability_type=vuln_type,
                                severity=severity,
                                confidence=0.85,
                                line_number=line_num,
                                code_snippet=line.strip(),
                                gas_impact=self._assess_gas_impact(vuln_type),
                                economic_impact=self._estimate_vulnerability_cost(vuln_type, severity),
                                exploit_scenario=self._generate_exploit_scenario(vuln_type),
                                remediation=self._get_remediation_guidance(vuln_type)
                            )
                            vulnerabilities.append(vulnerability)
                            
        except Exception as e:
            logger.error(f"DeFi vulnerability detection failed: {e}")
            
        return vulnerabilities

    def analyze_mev_vulnerabilities(self, contracts: List[Path]) -> List[Dict]:
        """
        Analyze Maximum Extractable Value (MEV) vulnerabilities.
        
        Args:
            contracts: List of contract files
            
        Returns:
            List of MEV vulnerability findings
        """
        logger.info("Analyzing MEV vulnerabilities")
        
        mev_vulnerabilities = []
        
        try:
            mev_patterns = [
                (r'swap\s*\([^)]*\)\s*external', 'MEV Sandwich Attack', 'High'),
                (r'liquidate\s*\([^)]*\)', 'MEV Liquidation Front-running', 'Medium'),
                (r'arbitrage\s*\([^)]*\)', 'MEV Arbitrage Extraction', 'Medium'),
                (r'auction\s*\([^)]*\)', 'MEV Auction Manipulation', 'High')
            ]
            
            for contract_path in contracts:
                content = contract_path.read_text(encoding='utf-8', errors='ignore')
                
                for pattern, vuln_type, severity in mev_patterns:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        line_num = content[:match.start()].count('\n') + 1
                        
                        mev_vulnerabilities.append({
                            'type': vuln_type,
                            'severity': severity,
                            'contract': contract_path.stem,
                            'line': line_num,
                            'potential_extraction': self._estimate_mev_extraction(vuln_type),
                            'mitigation': self._get_mev_mitigation(vuln_type)
                        })
                        
        except Exception as e:
            logger.error(f"MEV analysis failed: {e}")
            
        return mev_vulnerabilities

    def _discover_solidity_contracts(self, repo_path: str, progress: Progress, task_id: int) -> List[Path]:
        """Discover Solidity contract files."""
        progress.update(task_id, description="[blue]Finding Solidity contracts...")
        
        contracts = []
        repo_path = Path(repo_path)
        
        # Find .sol files
        for sol_file in repo_path.rglob("*.sol"):
            contracts.append(sol_file)
        
        progress.advance(task_id)
        progress.update(task_id, description="[blue]Analyzing contract structure...")
        
        # Analyze contract inheritance and dependencies
        contract_dependencies = self._analyze_contract_dependencies(contracts)
        
        progress.advance(task_id)
        
        logger.info(f"Discovered {len(contracts)} Solidity contracts")
        return contracts

    def _analyze_contract_vulnerabilities(self, contracts: List[Path], progress: Progress, task_id: int) -> List[SmartContractVulnerability]:
        """Analyze contracts for vulnerabilities."""
        vulnerabilities = []
        
        progress.update(task_id, description="[green]Scanning for reentrancy...")
        reentrancy_vulns = self._detect_reentrancy_vulnerabilities(contracts)
        vulnerabilities.extend(reentrancy_vulns)
        progress.advance(task_id)
        
        progress.update(task_id, description="[green]Checking access controls...")
        access_vulns = self._detect_access_control_issues(contracts)
        vulnerabilities.extend(access_vulns)
        progress.advance(task_id)
        
        progress.update(task_id, description="[green]Analyzing arithmetic operations...")
        arithmetic_vulns = self._detect_arithmetic_vulnerabilities(contracts)
        vulnerabilities.extend(arithmetic_vulns)
        progress.advance(task_id)
        
        progress.update(task_id, description="[green]Detecting novel patterns...")
        novel_vulns = self._detect_novel_blockchain_patterns(contracts)
        vulnerabilities.extend(novel_vulns)
        progress.advance(task_id)
        
        return vulnerabilities

    def _detect_reentrancy_vulnerabilities(self, contracts: List[Path]) -> List[SmartContractVulnerability]:
        """Detect reentrancy vulnerabilities."""
        vulnerabilities = []
        
        reentrancy_patterns = [
            (r'\.call\s*\([^)]*\)\s*;\s*balance\s*\[', 'Classic Reentrancy', 'Critical'),
            (r'transfer\s*\([^)]*\)\s*;\s*require', 'Check-Effect-Interaction', 'High'),
            (r'external.*payable.*{[^}]*balance\[', 'Cross-Function Reentrancy', 'High')
        ]
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                for pattern, vuln_type, severity in reentrancy_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        vulnerabilities.append(SmartContractVulnerability(
                            vulnerability_id=f"reentrancy_{hash(f'{contract_path}{line_num}')[:8]}",
                            contract_name=contract_path.stem,
                            function_name=self._extract_function_name(lines, line_num),
                            vulnerability_type=vuln_type,
                            severity=severity,
                            confidence=0.9,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            gas_impact='High',
                            economic_impact=self._estimate_vulnerability_cost(vuln_type, severity),
                            exploit_scenario=f"Reentrancy attack on {vuln_type}",
                            remediation="Use ReentrancyGuard or Checks-Effects-Interactions pattern"
                        ))
        
        return vulnerabilities

    def _detect_access_control_issues(self, contracts: List[Path]) -> List[SmartContractVulnerability]:
        """Detect access control vulnerabilities."""
        vulnerabilities = []
        
        access_patterns = [
            (r'function\s+\w+\s*\([^)]*\)\s*public\s*{[^}]*onlyOwner', 'Missing Access Control', 'High'),
            (r'modifier\s+onlyOwner\s*\(\s*\)\s*{[^}]*msg\.sender\s*==\s*owner', 'Weak Owner Check', 'Medium'),
            (r'tx\.origin\s*==\s*owner', 'tx.origin Access Control', 'High')
        ]
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            
            for pattern, vuln_type, severity in access_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE | re.DOTALL)
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    
                    vulnerabilities.append(SmartContractVulnerability(
                        vulnerability_id=f"access_{hash(f'{contract_path}{line_num}')[:8]}",
                        contract_name=contract_path.stem,
                        function_name=self._extract_function_name_from_match(match.group()),
                        vulnerability_type=vuln_type,
                        severity=severity,
                        confidence=0.8,
                        line_number=line_num,
                        code_snippet=match.group()[:100],
                        gas_impact='Medium',
                        economic_impact=self._estimate_vulnerability_cost(vuln_type, severity),
                        exploit_scenario=f"Access control bypass in {vuln_type}",
                        remediation="Implement proper access control modifiers"
                    ))
        
        return vulnerabilities

    def _detect_arithmetic_vulnerabilities(self, contracts: List[Path]) -> List[SmartContractVulnerability]:
        """Detect arithmetic vulnerabilities (overflow, underflow)."""
        vulnerabilities = []
        
        arithmetic_patterns = [
            (r'\+\+\s*balance\[', 'Integer Overflow', 'High'),
            (r'balance\[\w+\]\s*-\s*amount', 'Integer Underflow', 'High'),
            (r'unchecked\s*{[^}]*[\+\-\*\/]', 'Unchecked Arithmetic', 'Medium'),
            (r'SafeMath\s*\.\s*\w+\s*\(', 'SafeMath Usage', 'Info')  # Good practice
        ]
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                for pattern, vuln_type, severity in arithmetic_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        if severity != 'Info':  # Skip good practices
                            vulnerabilities.append(SmartContractVulnerability(
                                vulnerability_id=f"arithmetic_{hash(f'{contract_path}{line_num}')[:8]}",
                                contract_name=contract_path.stem,
                                function_name=self._extract_function_name(lines, line_num),
                                vulnerability_type=vuln_type,
                                severity=severity,
                                confidence=0.85,
                                line_number=line_num,
                                code_snippet=line.strip(),
                                gas_impact='Low',
                                economic_impact=self._estimate_vulnerability_cost(vuln_type, severity),
                                exploit_scenario=f"Arithmetic manipulation in {vuln_type}",
                                remediation="Use SafeMath library or Solidity 0.8+ built-in checks"
                            ))
        
        return vulnerabilities

    def _detect_novel_blockchain_patterns(self, contracts: List[Path]) -> List[SmartContractVulnerability]:
        """Detect novel blockchain-specific vulnerability patterns."""
        vulnerabilities = []
        
        novel_patterns = [
            # Cross-chain vulnerabilities
            (r'bridge\s*\([^)]*\)\s*external', 'Cross-Chain Bridge Risk', 'Critical'),
            (r'oracle\s*\([^)]*\)\s*view\s*returns', 'Oracle Manipulation', 'High'),
            (r'flashloan\s*\([^)]*\)\s*external', 'Flash Loan Attack Vector', 'Critical'),
            
            # Governance vulnerabilities
            (r'vote\s*\([^)]*\)\s*external', 'Governance Attack', 'High'),
            (r'propose\s*\([^)]*\)\s*external', 'Proposal Manipulation', 'Medium'),
            
            # MEV vulnerabilities
            (r'frontrun\s*\([^)]*\)', 'MEV Front-running', 'High'),
            (r'sandwich\s*\([^)]*\)', 'MEV Sandwich Attack', 'High'),
            
            # Layer 2 specific
            (r'rollup\s*\([^)]*\)', 'Layer 2 Rollup Risk', 'Medium'),
            (r'sidechain\s*\([^)]*\)', 'Sidechain Security Risk', 'Medium')
        ]
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                for pattern, vuln_type, severity in novel_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        vulnerabilities.append(SmartContractVulnerability(
                            vulnerability_id=f"novel_{hash(f'{contract_path}{line_num}')[:8]}",
                            contract_name=contract_path.stem,
                            function_name=self._extract_function_name(lines, line_num),
                            vulnerability_type=vuln_type,
                            severity=severity,
                            confidence=0.75,
                            line_number=line_num,
                            code_snippet=line.strip(),
                            gas_impact=self._assess_gas_impact(vuln_type),
                            economic_impact=self._estimate_vulnerability_cost(vuln_type, severity),
                            exploit_scenario=self._generate_exploit_scenario(vuln_type),
                            remediation=self._get_remediation_guidance(vuln_type)
                        ))
        
        return vulnerabilities

    def _analyze_defi_vulnerabilities(self, contracts: List[Path], progress: Progress, task_id: int) -> Dict[str, Any]:
        """Comprehensive DeFi vulnerability analysis."""
        progress.update(task_id, description="[yellow]Analyzing DeFi protocols...")
        
        defi_vulns = self.detect_defi_vulnerabilities(contracts)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Assessing MEV risks...")
        
        mev_vulns = self.analyze_mev_vulnerabilities(contracts)
        
        progress.advance(task_id)
        progress.update(task_id, description="[yellow]Calculating DeFi risk score...")
        
        risk_assessment = self._calculate_defi_risk_assessment(defi_vulns, mev_vulns, contracts)
        
        progress.advance(task_id)
        
        return {
            'defi_vulnerabilities': [v.__dict__ for v in defi_vulns],
            'mev_vulnerabilities': mev_vulns,
            'risk_assessment': risk_assessment,
            'total_vulnerabilities': len(defi_vulns) + len(mev_vulns)
        }

    def _assess_economic_impact(self, vulnerabilities: List[SmartContractVulnerability], 
                              context: Dict, progress: Progress, task_id: int) -> Dict[str, Any]:
        """Assess economic impact of smart contract vulnerabilities."""
        progress.update(task_id, description="[red]Calculating economic impact...")
        
        total_impact = sum(v.economic_impact for v in vulnerabilities)
        critical_count = len([v for v in vulnerabilities if v.severity == 'Critical'])
        
        progress.advance(task_id)
        progress.update(task_id, description="[red]Assessing market impact...")
        
        market_impact = self._assess_blockchain_market_impact(vulnerabilities, context)
        
        progress.advance(task_id)
        
        return {
            'total_economic_impact': total_impact,
            'critical_vulnerabilities': critical_count,
            'market_impact': market_impact,
            'tvl_at_risk': self._calculate_tvl_at_risk(vulnerabilities, context),
            'ecosystem_impact': self._assess_ecosystem_impact(vulnerabilities)
        }

    def _initialize_solidity_patterns(self) -> Dict[str, List[str]]:
        """Initialize Solidity vulnerability patterns."""
        return {
            'reentrancy': [
                r'\.call\s*\([^)]*\)',
                r'\.send\s*\([^)]*\)',
                r'\.transfer\s*\([^)]*\)'
            ],
            'access_control': [
                r'onlyOwner',
                r'require\s*\(\s*msg\.sender\s*==',
                r'modifier\s+\w+\s*\('
            ],
            'arithmetic': [
                r'SafeMath',
                r'unchecked\s*{',
                r'[\+\-\*\/]\s*='
            ]
        }

    def _initialize_defi_patterns(self) -> Dict[str, List[str]]:
        """Initialize DeFi-specific patterns."""
        return {
            'flash_loans': [
                r'flashLoan\s*\(',
                r'flashBorrow\s*\(',
                r'borrow\s*\([^)]*\)\s*external'
            ],
            'price_oracles': [
                r'getPrice\s*\(',
                r'oracle\s*\.',
                r'chainlink\s*\.'
            ],
            'liquidity': [
                r'addLiquidity\s*\(',
                r'removeLiquidity\s*\(',
                r'swap\s*\('
            ]
        }

    def _initialize_gas_patterns(self) -> Dict[str, List[str]]:
        """Initialize gas optimization patterns."""
        return {
            'gas_inefficient': [
                r'for\s*\([^)]*length[^)]*\)',
                r'storage\s+\w+\[\]\s+',
                r'string\s+memory\s+'
            ],
            'gas_optimized': [
                r'assembly\s*{',
                r'unchecked\s*{',
                r'calldata\s+'
            ]
        }

    def _extract_function_name(self, lines: List[str], line_num: int) -> str:
        """Extract function name from context."""
        # Look backwards for function declaration
        for i in range(max(0, line_num - 10), line_num):
            if i < len(lines):
                match = re.search(r'function\s+(\w+)\s*\(', lines[i])
                if match:
                    return match.group(1)
        return 'unknown'

    def _extract_function_name_from_match(self, match_text: str) -> str:
        """Extract function name from matched text."""
        match = re.search(r'function\s+(\w+)\s*\(', match_text)
        return match.group(1) if match else 'unknown'

    def _assess_gas_impact(self, vuln_type: str) -> str:
        """Assess gas impact of vulnerability type."""
        high_gas_impact = ['Flash Loan Reentrancy', 'Cross-Chain Bridge Risk']
        medium_gas_impact = ['Oracle Manipulation', 'MEV Front-running']
        
        if vuln_type in high_gas_impact:
            return 'High'
        elif vuln_type in medium_gas_impact:
            return 'Medium'
        else:
            return 'Low'

    def _estimate_vulnerability_cost(self, vuln_type: str, severity: str) -> float:
        """Estimate economic cost of vulnerability."""
        base_costs = {
            'Critical': 1000000,  # $1M
            'High': 500000,      # $500K
            'Medium': 100000,    # $100K
            'Low': 25000         # $25K
        }
        
        # DeFi-specific multipliers
        defi_multipliers = {
            'Flash Loan Reentrancy': 5.0,
            'Oracle Manipulation': 4.0,
            'Cross-Chain Bridge Risk': 6.0,
            'MEV Front-running': 2.0
        }
        
        base_cost = base_costs.get(severity, 100000)
        multiplier = defi_multipliers.get(vuln_type, 1.0)
        
        return base_cost * multiplier

    def _generate_exploit_scenario(self, vuln_type: str) -> str:
        """Generate exploit scenario for vulnerability type."""
        scenarios = {
            'Flash Loan Reentrancy': 'Attacker uses flash loan to manipulate contract state during reentrancy',
            'Oracle Manipulation': 'Attacker manipulates price oracle to extract value from protocol',
            'Cross-Chain Bridge Risk': 'Attacker exploits bridge logic to mint tokens on target chain',
            'MEV Front-running': 'MEV bot front-runs user transactions for profit extraction'
        }
        
        return scenarios.get(vuln_type, f"Exploitation of {vuln_type} vulnerability")

    def _get_remediation_guidance(self, vuln_type: str) -> str:
        """Get remediation guidance for vulnerability type."""
        remediations = {
            'Flash Loan Reentrancy': 'Implement ReentrancyGuard and follow CEI pattern',
            'Oracle Manipulation': 'Use multiple oracle sources and TWAP pricing',
            'Cross-Chain Bridge Risk': 'Implement proper validation and rate limiting',
            'MEV Front-running': 'Use commit-reveal schemes or private mempools'
        }
        
        return remediations.get(vuln_type, f"Review and secure {vuln_type} implementation")

    def _estimate_mev_extraction(self, vuln_type: str) -> float:
        """Estimate potential MEV extraction value."""
        mev_estimates = {
            'MEV Sandwich Attack': 50000,    # $50K per attack
            'MEV Liquidation Front-running': 25000,  # $25K per liquidation
            'MEV Arbitrage Extraction': 15000,      # $15K per arbitrage
            'MEV Auction Manipulation': 100000      # $100K per auction
        }
        
        return mev_estimates.get(vuln_type, 10000)

    def _get_mev_mitigation(self, vuln_type: str) -> str:
        """Get MEV mitigation strategies."""
        mitigations = {
            'MEV Sandwich Attack': 'Use private mempools or commit-reveal schemes',
            'MEV Liquidation Front-running': 'Implement liquidation delays and randomization',
            'MEV Arbitrage Extraction': 'Use batch auctions or fair ordering protocols',
            'MEV Auction Manipulation': 'Implement sealed-bid auctions with penalties'
        }
        
        return mitigations.get(vuln_type, 'Implement MEV protection mechanisms')

    def _analyze_contract_dependencies(self, contracts: List[Path]) -> Dict[str, List[str]]:
        """Analyze contract dependencies and inheritance."""
        dependencies = {}
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            
            # Find imports
            imports = re.findall(r'import\s+[\'"]([^\'"]+)[\'"]', content)
            
            # Find inheritance
            inheritance = re.findall(r'contract\s+\w+\s+is\s+([^{]+)', content)
            
            dependencies[contract_path.stem] = imports + inheritance
        
        return dependencies

    def _calculate_defi_risk_assessment(self, defi_vulns: List, mev_vulns: List, contracts: List[Path]) -> DeFiRiskAssessment:
        """Calculate comprehensive DeFi risk assessment."""
        total_vulns = len(defi_vulns) + len(mev_vulns)
        critical_vulns = len([v for v in defi_vulns if v.severity == 'Critical'])
        
        # Estimate TVL at risk (mock calculation)
        estimated_tvl = len(contracts) * 10000000  # $10M per contract estimate
        
        risk_score = min((total_vulns * 0.1) + (critical_vulns * 0.3), 1.0)
        
        return DeFiRiskAssessment(
            protocol_name="Analyzed Protocol",
            total_value_locked=estimated_tvl,
            risk_score=risk_score,
            vulnerability_count=total_vulns,
            critical_vulnerabilities=critical_vulns,
            economic_exposure=sum(v.economic_impact for v in defi_vulns),
            liquidity_risk='High' if critical_vulns > 0 else 'Medium'
        )

    def _identify_gas_optimizations(self, contracts: List[Path]) -> List[Dict]:
        """Identify gas optimization opportunities."""
        optimizations = []
        
        for contract_path in contracts:
            content = contract_path.read_text(encoding='utf-8', errors='ignore')
            
            # Gas inefficiency patterns
            inefficiencies = [
                (r'for\s*\([^)]*\.length[^)]*\)', 'Cache array length in loops'),
                (r'storage\s+\w+\[\]', 'Use memory for temporary arrays'),
                (r'string\s+memory\s+\w+\s*=', 'Use bytes32 for short strings')
            ]
            
            for pattern, optimization in inefficiencies:
                matches = re.finditer(pattern, content)
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    optimizations.append({
                        'contract': contract_path.stem,
                        'line': line_num,
                        'optimization': optimization,
                        'estimated_gas_savings': self._estimate_gas_savings(optimization)
                    })
        
        return optimizations

    def _calculate_security_score(self, vulnerabilities: List[SmartContractVulnerability]) -> float:
        """Calculate overall security score for the contracts."""
        if not vulnerabilities:
            return 10.0  # Perfect score
        
        # Deduct points based on severity
        total_deduction = 0
        for vuln in vulnerabilities:
            if vuln.severity == 'Critical':
                total_deduction += 3.0
            elif vuln.severity == 'High':
                total_deduction += 2.0
            elif vuln.severity == 'Medium':
                total_deduction += 1.0
            else:
                total_deduction += 0.5
        
        return max(0.0, 10.0 - total_deduction)

    def _display_blockchain_summary(self, results: Dict):
        """Display blockchain analysis summary."""
        table = Table(title="⛓️ Blockchain Security Analysis", show_header=True, header_style="bold blue")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")
        
        table.add_row("Contracts Analyzed", str(results['contracts_analyzed']))
        table.add_row("Total Vulnerabilities", str(len(results['vulnerabilities'])))
        table.add_row("Critical Issues", str(len([v for v in results['vulnerabilities'] if v.severity == 'Critical'])))
        table.add_row("Security Score", f"{results['security_score']:.1f}/10.0")
        table.add_row("Economic Impact", f"${results['economic_impact'].get('total_economic_impact', 0):,.0f}")
        
        self.console.print(table)

    def _estimate_gas_savings(self, optimization: str) -> int:
        """Estimate gas savings from optimization."""
        savings_map = {
            'Cache array length in loops': 2000,
            'Use memory for temporary arrays': 5000,
            'Use bytes32 for short strings': 1000
        }
        return savings_map.get(optimization, 500)

    def _calculate_tvl_at_risk(self, vulnerabilities: List, context: Dict) -> float:
        """Calculate Total Value Locked at risk."""
        # Mock calculation - in production would integrate with DeFi protocols
        critical_vulns = len([v for v in vulnerabilities if v.severity == 'Critical'])
        return critical_vulns * 10000000  # $10M per critical vulnerability

    def _assess_ecosystem_impact(self, vulnerabilities: List) -> str:
        """Assess impact on broader blockchain ecosystem."""
        critical_count = len([v for v in vulnerabilities if v.severity == 'Critical'])
        
        if critical_count > 3:
            return 'Severe ecosystem disruption possible'
        elif critical_count > 1:
            return 'Significant ecosystem impact'
        else:
            return 'Limited ecosystem impact'

    def _assess_blockchain_market_impact(self, vulnerabilities: List, context: Dict) -> Dict[str, Any]:
        """Assess impact on blockchain market."""
        return {
            'market_confidence_impact': 'High' if len(vulnerabilities) > 5 else 'Medium',
            'token_price_impact': 'Negative' if any(v.severity == 'Critical' for v in vulnerabilities) else 'Minimal',
            'adoption_impact': 'Delayed' if len(vulnerabilities) > 10 else 'Minimal'
        }