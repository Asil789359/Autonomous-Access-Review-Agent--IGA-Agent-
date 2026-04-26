"""
Main IGA Agent Class
Orchestrates the entire access review process
"""

import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
import os
from dotenv import load_dotenv

from .iam_scanner import IAMScanner
from ..analyzers.graph_analyzer import GraphAnalyzer
from ..analyzers.anomaly_detector import AnomalyDetector
from ..analyzers.risk_scorer import RiskScorer
from ..analyzers.llm_reasoner import LLMReasoner
from ..reporting.compliance_generator import ComplianceReportGenerator

load_dotenv()

class IGAAgent:
    """Main IGA Agent that orchestrates permission analysis"""
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize the IGA Agent"""
        self.config = self._load_config(config_path)
        self.logger = self._setup_logging()
        
        # Initialize components
        self.iam_scanner = IAMScanner(
            aws_access_key=os.getenv('AWS_ACCESS_KEY_ID'),
            aws_secret_key=os.getenv('AWS_SECRET_ACCESS_KEY'),
            aws_region=os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
        )
        
        self.graph_analyzer = GraphAnalyzer()
        self.anomaly_detector = AnomalyDetector()
        self.risk_scorer = RiskScorer(self.config.get('risk_scoring', {}))
        self.llm_reasoner = LLMReasoner(
            api_key=os.getenv('OPENAI_API_KEY'),
            model=os.getenv('OPENAI_MODEL', 'gpt-4')
        )
        self.compliance_generator = ComplianceReportGenerator()
    
    def _load_config(self, config_path: Optional[str]) -> Dict[str, Any]:
        """Load configuration from file or use defaults"""
        default_config = {
            'risk_scoring': {
                'high_risk_threshold': 0.8,
                'medium_risk_threshold': 0.5,
                'unused_permission_days': 90,
                'admin_access_weight': 0.3,
                'wildcard_permission_weight': 0.4,
                'unused_account_weight': 0.2,
                'cross_account_weight': 0.1
            },
            'anomaly_detection': {
                'isolation_forest_contamination': 0.1,
                'min_cluster_size': 3,
                'permission_similarity_threshold': 0.8
            },
            'compliance': {
                'standards': ['SOC2', 'ISO27001', 'NIST'],
                'report_format': 'html',
                'include_recommendations': True
            }
        }
        
        if config_path and Path(config_path).exists():
            with open(config_path, 'r') as f:
                user_config = json.load(f)
                default_config.update(user_config)
        
        return default_config
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        log_level = os.getenv('LOG_LEVEL', 'INFO')
        logging.basicConfig(
            level=getattr(logging, log_level),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        return logging.getLogger(__name__)
    
    async def scan_iam_permissions(self) -> Dict[str, Any]:
        """Scan AWS IAM permissions and return comprehensive results"""
        self.logger.info("Starting IAM permissions scan")
        
        try:
            # Perform IAM scan
            scan_results = await self.iam_scanner.scan_all_permissions()
            
            # Build permission graph
            self.logger.info("Building permission graph")
            graph_data = self.graph_analyzer.build_permission_graph(scan_results)
            scan_results['graph_analysis'] = graph_data
            
            self.logger.info("IAM scan completed successfully")
            return scan_results
            
        except Exception as e:
            self.logger.error(f"Error during IAM scan: {str(e)}")
            raise
    
    async def analyze_risks(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Perform comprehensive risk analysis on scan results"""
        self.logger.info("Starting risk analysis")
        
        try:
            # Risk scoring
            self.logger.info("Calculating risk scores")
            risk_scores = self.risk_scorer.calculate_risk_scores(scan_results)
            
            # Anomaly detection
            self.logger.info("Detecting permission anomalies")
            anomalies = self.anomaly_detector.detect_anomalies(scan_results)
            
            # LLM reasoning for complex patterns
            self.logger.info("Performing LLM reasoning analysis")
            llm_analysis = await self.llm_reasoner.analyze_permissions(scan_results, risk_scores)
            
            # Compile risk analysis
            risk_analysis = {
                'analysis_timestamp': datetime.utcnow().isoformat(),
                'risk_scores': risk_scores,
                'anomalies': anomalies,
                'llm_insights': llm_analysis,
                'risk_distribution': self._calculate_risk_distribution(risk_scores),
                'high_risk_entities': self._identify_high_risk_entities(risk_scores),
                'recommendations': self._generate_recommendations(risk_scores, anomalies, llm_analysis)
            }
            
            self.logger.info("Risk analysis completed")
            return risk_analysis
            
        except Exception as e:
            self.logger.error(f"Error during risk analysis: {str(e)}")
            raise
    
    async def generate_compliance_report(self, risk_analysis: Dict[str, Any]) -> str:
        """Generate compliance report (SOC2 style)"""
        self.logger.info("Generating compliance report")
        
        try:
            report_html = await self.compliance_generator.generate_report(
                risk_analysis, 
                self.config.get('compliance', {})
            )
            
            self.logger.info("Compliance report generated successfully")
            return report_html
            
        except Exception as e:
            self.logger.error(f"Error generating compliance report: {str(e)}")
            raise
    
    def save_results(self, results: Dict[str, Any], file_path: str):
        """Save results to JSON file"""
        try:
            # Ensure directory exists
            Path(file_path).parent.mkdir(parents=True, exist_ok=True)
            
            # Convert datetime objects to strings for JSON serialization
            json_results = self._serialize_datetime(results)
            
            with open(file_path, 'w') as f:
                json.dump(json_results, f, indent=2, default=str)
            
            self.logger.info(f"Results saved to {file_path}")
            
        except Exception as e:
            self.logger.error(f"Error saving results: {str(e)}")
            raise
    
    def load_results(self, file_path: str) -> Dict[str, Any]:
        """Load results from JSON file"""
        try:
            with open(file_path, 'r') as f:
                results = json.load(f)
            
            self.logger.info(f"Results loaded from {file_path}")
            return results
            
        except Exception as e:
            self.logger.error(f"Error loading results: {str(e)}")
            raise
    
    def _serialize_datetime(self, obj: Any) -> Any:
        """Convert datetime objects to strings for JSON serialization"""
        if isinstance(obj, dict):
            return {k: self._serialize_datetime(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._serialize_datetime(item) for item in obj]
        elif isinstance(obj, datetime):
            return obj.isoformat()
        else:
            return obj
    
    def _calculate_risk_distribution(self, risk_scores: Dict[str, Any]) -> Dict[str, int]:
        """Calculate distribution of risk levels"""
        distribution = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
        
        high_threshold = self.config['risk_scoring']['high_risk_threshold']
        medium_threshold = self.config['risk_scoring']['medium_risk_threshold']
        
        for entity_type, entities in risk_scores.items():
            if isinstance(entities, dict):
                for entity_name, score_data in entities.items():
                    score = score_data.get('overall_score', 0)
                    if score >= high_threshold:
                        distribution['critical'] += 1
                    elif score >= medium_threshold:
                        distribution['high'] += 1
                    elif score >= 0.3:
                        distribution['medium'] += 1
                    else:
                        distribution['low'] += 1
        
        return distribution
    
    def _identify_high_risk_entities(self, risk_scores: Dict[str, Any]) -> Dict[str, List[str]]:
        """Identify entities with high risk scores"""
        high_risk_entities = {'users': [], 'roles': [], 'policies': []}
        
        high_threshold = self.config['risk_scoring']['high_risk_threshold']
        
        for entity_type in ['users', 'roles', 'policies']:
            if entity_type in risk_scores:
                for entity_name, score_data in risk_scores[entity_type].items():
                    if score_data.get('overall_score', 0) >= high_threshold:
                        high_risk_entities[entity_type].append(entity_name)
        
        return high_risk_entities
    
    def _generate_recommendations(self, risk_scores: Dict[str, Any], 
                                anomalies: Dict[str, Any], 
                                llm_analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Generate actionable recommendations based on analysis"""
        recommendations = []
        
        # Risk-based recommendations
        high_risk_entities = self._identify_high_risk_entities(risk_scores)
        
        for entity_type, entities in high_risk_entities.items():
            for entity_name in entities:
                if entity_type == 'users':
                    recommendations.append({
                        'type': 'user_permission_review',
                        'priority': 'high',
                        'entity': entity_name,
                        'action': 'Review and restrict user permissions',
                        'reason': f'User {entity_name} has high risk score',
                        'category': 'security'
                    })
                elif entity_type == 'roles':
                    recommendations.append({
                        'type': 'role_permission_review',
                        'priority': 'high',
                        'entity': entity_name,
                        'action': 'Review role permissions and apply principle of least privilege',
                        'reason': f'Role {entity_name} has high risk score',
                        'category': 'security'
                    })
                elif entity_type == 'policies':
                    recommendations.append({
                        'type': 'policy_restriction',
                        'priority': 'medium',
                        'entity': entity_name,
                        'action': 'Restrict policy permissions and remove wildcards',
                        'reason': f'Policy {entity_name} has high risk score',
                        'category': 'policy'
                    })
        
        # Anomaly-based recommendations
        if 'outliers' in anomalies:
            for outlier in anomalies['outliers']:
                recommendations.append({
                    'type': 'anomaly_investigation',
                    'priority': 'medium',
                    'entity': outlier.get('entity', 'unknown'),
                    'action': 'Investigate permission anomaly',
                    'reason': f"Unusual permission pattern detected: {outlier.get('description', 'N/A')}",
                    'category': 'anomaly'
                })
        
        # LLM-based recommendations
        if 'recommendations' in llm_analysis:
            for llm_rec in llm_analysis['recommendations']:
                recommendations.append({
                    'type': 'llm_insight',
                    'priority': llm_rec.get('priority', 'medium'),
                    'entity': llm_rec.get('entity', 'general'),
                    'action': llm_rec.get('action', 'Review permissions'),
                    'reason': llm_rec.get('reason', 'AI analysis recommendation'),
                    'category': 'ai_insight'
                })
        
        # Sort recommendations by priority
        priority_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        recommendations.sort(key=lambda x: priority_order.get(x['priority'], 3))
        
        return recommendations
    
    async def run_full_analysis(self, output_dir: str = "data") -> Dict[str, str]:
        """Run complete analysis pipeline and return file paths"""
        self.logger.info("Starting full analysis pipeline")
        
        # Ensure output directory exists
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        # Step 1: Scan IAM permissions
        scan_results = await self.scan_iam_permissions()
        scan_file = f"{output_dir}/iam_scan_results.json"
        self.save_results(scan_results, scan_file)
        
        # Step 2: Analyze risks
        risk_analysis = await self.analyze_risks(scan_results)
        risk_file = f"{output_dir}/risk_assessment.json"
        self.save_results(risk_analysis, risk_file)
        
        # Step 3: Generate compliance report
        report_html = await self.generate_compliance_report(risk_analysis)
        report_file = f"{output_dir}/compliance_report.html"
        with open(report_file, 'w') as f:
            f.write(report_html)
        
        self.logger.info("Full analysis pipeline completed")
        
        return {
            'scan_results': scan_file,
            'risk_analysis': risk_file,
            'compliance_report': report_file
        }
