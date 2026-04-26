"""
Compliance Report Generator
Generates SOC2 style compliance reports with detailed analysis and recommendations
"""

import json
from datetime import datetime
from typing import Dict, List, Any
import logging
from jinja2 import Template

logger = logging.getLogger(__name__)

class ComplianceReportGenerator:
    """Generates comprehensive compliance reports"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    async def generate_report(self, risk_analysis: Dict[str, Any], 
                            config: Dict[str, Any] = None) -> str:
        """
        Generate comprehensive compliance report
        Returns HTML report
        """
        try:
            self.logger.info("Generating compliance report")
            
            config = config or {}
            
            # Prepare report data
            report_data = self._prepare_report_data(risk_analysis, config)
            
            # Generate HTML report
            html_report = self._generate_html_report(report_data)
            
            self.logger.info("Compliance report generated successfully")
            return html_report
            
        except Exception as e:
            self.logger.error(f"Error generating compliance report: {str(e)}")
            raise
    
    def _prepare_report_data(self, risk_analysis: Dict[str, Any], 
                           config: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare data for report generation"""
        
        # Extract key metrics
        risk_scores = risk_analysis.get('risk_scores', {})
        anomalies = risk_analysis.get('anomalies', {})
        llm_insights = risk_analysis.get('llm_insights', {})
        
        # Calculate compliance metrics
        compliance_metrics = self._calculate_compliance_metrics(risk_scores, anomalies)
        
        # Prepare executive summary
        executive_summary = self._generate_executive_summary(
            risk_scores, anomalies, llm_insights, compliance_metrics
        )
        
        # Prepare detailed findings
        detailed_findings = self._prepare_detailed_findings(
            risk_scores, anomalies, llm_insights
        )
        
        # Prepare recommendations
        recommendations = self._prepare_recommendations(
            risk_analysis, llm_insights
        )
        
        # Prepare appendices
        appendices = self._prepare_appendices(risk_analysis)
        
        return {
            'report_metadata': {
                'title': 'IAM Access Review Compliance Report',
                'generated_at': datetime.utcnow().isoformat(),
                'standards': config.get('standards', ['SOC2', 'ISO27001', 'NIST']),
                'version': '1.0',
                'period': f"Q{(datetime.utcnow().month - 1) // 3 + 1} {datetime.utcnow().year}"
            },
            'executive_summary': executive_summary,
            'compliance_metrics': compliance_metrics,
            'detailed_findings': detailed_findings,
            'recommendations': recommendations,
            'appendices': appendices,
            'risk_analysis': risk_analysis
        }
    
    def _calculate_compliance_metrics(self, risk_scores: Dict[str, Any], 
                                    anomalies: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate compliance metrics"""
        
        # Risk distribution
        risk_distribution = risk_scores.get('overall_risk_metrics', {}).get('risk_distribution', {})
        total_entities = sum(risk_distribution.values())
        
        # Compliance scores by standard
        compliance_scores = {
            'SOC2': self._calculate_soc2_score(risk_scores, anomalies),
            'ISO27001': self._calculate_iso27001_score(risk_scores, anomalies),
            'NIST': self._calculate_nist_score(risk_scores, anomalies),
            'Overall': 0.0
        }
        
        # Calculate overall score
        if compliance_scores['SOC2'] and compliance_scores['ISO27001'] and compliance_scores['NIST']:
            compliance_scores['Overall'] = (
                compliance_scores['SOC2'] * 0.4 + 
                compliance_scores['ISO27001'] * 0.3 + 
                compliance_scores['NIST'] * 0.3
            )
        
        # Control coverage
        control_coverage = self._calculate_control_coverage(risk_scores, anomalies)
        
        # Risk trends
        risk_trends = self._calculate_risk_trends(risk_scores)
        
        return {
            'compliance_scores': compliance_scores,
            'risk_distribution': risk_distribution,
            'total_entities_assessed': total_entities,
            'control_coverage': control_coverage,
            'risk_trends': risk_trends,
            'high_risk_count': risk_distribution.get('high', 0) + risk_distribution.get('critical', 0),
            'compliance_status': self._determine_compliance_status(compliance_scores['Overall'])
        }
    
    def _calculate_soc2_score(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any]) -> float:
        """Calculate SOC2 compliance score"""
        score = 1.0
        
        # Deductions for high-risk entities
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        risk_distribution = overall_metrics.get('risk_distribution', {})
        total_entities = sum(risk_distribution.values())
        
        if total_entities > 0:
            high_critical_percentage = (risk_distribution.get('high', 0) + risk_distribution.get('critical', 0)) / total_entities
            score -= high_critical_percentage * 0.4
        
        # Deductions for anomalies
        anomaly_summary = anomalies.get('anomaly_summary', {})
        if anomaly_summary.get('total_anomalies', 0) > 0:
            high_risk_anomalies = anomaly_summary.get('by_risk_level', {}).get('high', 0)
            score -= min(high_risk_anomalies * 0.05, 0.3)
        
        # Deductions for security issues
        llm_insights = anomalies.get('llm_insights', {})
        security_insights = llm_insights.get('security_insights', {})
        critical_issues = security_insights.get('critical_issues', [])
        if critical_issues:
            score -= min(len(critical_issues) * 0.1, 0.3)
        
        return max(score, 0.0)
    
    def _calculate_iso27001_score(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any]) -> float:
        """Calculate ISO27001 compliance score"""
        score = 1.0
        
        # Similar to SOC2 but with different weighting
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        risk_distribution = overall_metrics.get('risk_distribution', {})
        total_entities = sum(risk_distribution.values())
        
        if total_entities > 0:
            high_critical_percentage = (risk_distribution.get('high', 0) + risk_distribution.get('critical', 0)) / total_entities
            score -= high_critical_percentage * 0.3
        
        # Focus on access control (Annex A.9)
        anomaly_summary = anomalies.get('anomaly_summary', {})
        permission_anomalies = anomaly_summary.get('by_type', {}).get('permission_anomalies', 0)
        score -= min(permission_anomalies * 0.02, 0.2)
        
        return max(score, 0.0)
    
    def _calculate_nist_score(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any]) -> float:
        """Calculate NIST Cybersecurity Framework score"""
        score = 1.0
        
        # Focus on Identify, Protect, Detect, Respond, Recover
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        risk_distribution = overall_metrics.get('risk_distribution', {})
        total_entities = sum(risk_distribution.values())
        
        if total_entities > 0:
            critical_percentage = risk_distribution.get('critical', 0) / total_entities
            score -= critical_percentage * 0.5
        
        # Detection capabilities
        anomaly_summary = anomalies.get('anomaly_summary', {})
        detected_anomalies = anomaly_summary.get('total_anomalies', 0)
        if detected_anomalies > 0:
            score += min(detected_anomalies * 0.01, 0.1)  # Bonus for detection
        
        return max(min(score, 1.0), 0.0)
    
    def _calculate_control_coverage(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate control coverage metrics"""
        
        # Define key controls
        key_controls = {
            'access_control': {'covered': 0, 'total': 0, 'effective': 0},
            'privilege_management': {'covered': 0, 'total': 0, 'effective': 0},
            'monitoring': {'covered': 0, 'total': 0, 'effective': 0},
            'incident_response': {'covered': 0, 'total': 0, 'effective': 0}
        }
        
        # Assess control coverage based on risk scores and anomalies
        for entity_type, entities in risk_scores.items():
            if entity_type in ['users', 'roles', 'policies']:
                key_controls['access_control']['total'] += len(entities)
                
                for entity_name, entity_data in entities.items():
                    risk_level = entity_data.get('risk_level', 'low')
                    
                    if risk_level in ['low', 'medium']:
                        key_controls['access_control']['effective'] += 1
                        key_controls['access_control']['covered'] += 1
                    else:
                        key_controls['access_control']['covered'] += 1
        
        # Calculate coverage percentages
        for control, data in key_controls.items():
            if data['total'] > 0:
                data['coverage_percentage'] = (data['covered'] / data['total']) * 100
                data['effectiveness_percentage'] = (data['effective'] / data['total']) * 100
            else:
                data['coverage_percentage'] = 0
                data['effectiveness_percentage'] = 0
        
        return key_controls
    
    def _calculate_risk_trends(self, risk_scores: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate risk trends (simplified for current version)"""
        
        # In a real implementation, this would compare with historical data
        # For now, we'll provide a placeholder
        
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        average_scores = overall_metrics.get('average_risk_scores', {})
        
        return {
            'trend_direction': 'stable',  # Would be calculated from historical data
            'risk_velocity': 0.0,  # Would be calculated from historical data
            'current_average_score': sum(average_scores.values()) / len(average_scores) if average_scores else 0.0,
            'risk_categories': {
                'increasing': [],
                'decreasing': [],
                'stable': []
            }
        }
    
    def _determine_compliance_status(self, overall_score: float) -> str:
        """Determine overall compliance status"""
        if overall_score >= 0.9:
            return 'Fully Compliant'
        elif overall_score >= 0.8:
            return 'Largely Compliant'
        elif overall_score >= 0.7:
            return 'Partially Compliant'
        elif overall_score >= 0.6:
            return 'Significant Gaps'
        else:
            return 'Non-Compliant'
    
    def _generate_executive_summary(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any],
                                  llm_insights: Dict[str, Any], compliance_metrics: Dict[str, Any]) -> Dict[str, Any]:
        """Generate executive summary"""
        
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        risk_distribution = overall_metrics.get('risk_distribution', {})
        total_entities = compliance_metrics.get('total_entities_assessed', 0)
        
        # Key findings
        key_findings = []
        
        # High-risk entities
        high_risk_count = risk_distribution.get('high', 0) + risk_distribution.get('critical', 0)
        if high_risk_count > 0:
            key_findings.append(f"{high_risk_count} entities identified as high or critical risk")
        
        # Anomalies
        anomaly_summary = anomalies.get('anomaly_summary', {})
        total_anomalies = anomaly_summary.get('total_anomalies', 0)
        if total_anomalies > 0:
            key_findings.append(f"{total_anomalies} permission anomalies detected")
        
        # Compliance score
        overall_compliance_score = compliance_metrics.get('compliance_scores', {}).get('Overall', 0.0)
        compliance_status = compliance_metrics.get('compliance_status', 'Unknown')
        key_findings.append(f"Overall compliance score: {overall_compliance_score:.1%} ({compliance_status})")
        
        # Critical security issues
        security_insights = llm_insights.get('security_insights', {})
        critical_issues = security_insights.get('critical_issues', [])
        if critical_issues:
            key_findings.append(f"{len(critical_issues)} critical security issues identified")
        
        return {
            'overview': f"This report provides a comprehensive analysis of IAM access controls and compliance status for {total_entities} assessed entities.",
            'key_findings': key_findings,
            'risk_summary': {
                'total_entities': total_entities,
                'high_risk_entities': high_risk_count,
                'risk_distribution': risk_distribution
            },
            'compliance_summary': {
                'overall_score': overall_compliance_score,
                'status': compliance_status,
                'soc2_score': compliance_metrics.get('compliance_scores', {}).get('SOC2', 0.0),
                'iso27001_score': compliance_metrics.get('compliance_scores', {}).get('ISO27001', 0.0),
                'nist_score': compliance_metrics.get('compliance_scores', {}).get('NIST', 0.0)
            },
            'priority_actions': self._identify_priority_actions(risk_scores, anomalies, llm_insights)
        }
    
    def _identify_priority_actions(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any],
                                 llm_insights: Dict[str, Any]) -> List[str]:
        """Identify priority actions for executive summary"""
        actions = []
        
        # Critical security issues
        security_insights = llm_insights.get('security_insights', {})
        critical_issues = security_insights.get('critical_issues', [])
        if critical_issues:
            actions.append("Address critical security issues immediately")
        
        # High-risk entities
        overall_metrics = risk_scores.get('overall_risk_metrics', {})
        high_risk_entities = overall_metrics.get('highest_risk_entities', {})
        for entity_type, entities in high_risk_entities.items():
            if entities and entities[0].get('risk_level') in ['high', 'critical']:
                actions.append(f"Review and remediate high-risk {entity_type}")
                break
        
        # Anomalies
        anomaly_summary = anomalies.get('anomaly_summary', {})
        high_risk_anomalies = anomaly_summary.get('by_risk_level', {}).get('high', 0)
        if high_risk_anomalies > 0:
            actions.append("Investigate and resolve high-risk anomalies")
        
        # Compliance gaps
        compliance_analysis = llm_insights.get('compliance_analysis', {})
        compliance_gaps = compliance_analysis.get('compliance_gaps', [])
        if compliance_gaps:
            actions.append("Address compliance gaps for regulatory requirements")
        
        return actions[:5]  # Top 5 priority actions
    
    def _prepare_detailed_findings(self, risk_scores: Dict[str, Any], anomalies: Dict[str, Any],
                                 llm_insights: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare detailed findings section"""
        
        return {
            'risk_analysis': {
                'highest_risk_entities': risk_scores.get('overall_risk_metrics', {}).get('highest_risk_entities', {}),
                'risk_factor_analysis': self._analyze_risk_factors(risk_scores),
                'risk_heatmap_data': self._prepare_risk_heatmap_data(risk_scores)
            },
            'anomaly_analysis': {
                'statistical_outliers': anomalies.get('outliers', []),
                'permission_anomalies': anomalies.get('permission_anomalies', []),
                'usage_anomalies': anomalies.get('usage_anomalies', []),
                'anomaly_patterns': self._identify_anomaly_patterns(anomalies)
            },
            'security_analysis': {
                'critical_issues': llm_insights.get('security_insights', {}).get('critical_issues', []),
                'anti_patterns': llm_insights.get('security_insights', {}).get('anti_patterns', []),
                'privilege_escalation_risks': llm_insights.get('security_insights', {}).get('privilege_escalation_risks', []),
                'access_control_weaknesses': llm_insights.get('security_insights', {}).get('access_control_weaknesses', [])
            },
            'compliance_analysis': {
                'compliance_gaps': llm_insights.get('compliance_analysis', {}).get('compliance_gaps', []),
                'audit_findings': llm_insights.get('compliance_analysis', {}).get('audit_findings', []),
                'improvement_areas': llm_insights.get('compliance_analysis', {}).get('improvement_areas', [])
            }
        }
    
    def _analyze_risk_factors(self, risk_scores: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze common risk factors across entities"""
        
        risk_factors = {
            'admin_access': {'count': 0, 'percentage': 0.0, 'entities': []},
            'wildcard_permissions': {'count': 0, 'percentage': 0.0, 'entities': []},
            'unused_accounts': {'count': 0, 'percentage': 0.0, 'entities': []},
            'cross_account_access': {'count': 0, 'percentage': 0.0, 'entities': []}
        }
        
        total_entities = 0
        
        for entity_type, entities in risk_scores.items():
            if entity_type in ['users', 'roles', 'policies']:
                total_entities += len(entities)
                
                for entity_name, entity_data in entities.items():
                    risk_factors_data = entity_data.get('risk_factors', {})
                    
                    for factor, factor_data in risk_factors.items():
                        if risk_factors_data.get(factor, 0) > 0.5:  # High contribution
                            factor_data['count'] += 1
                            factor_data['entities'].append(entity_name)
        
        # Calculate percentages
        if total_entities > 0:
            for factor_data in risk_factors.values():
                factor_data['percentage'] = (factor_data['count'] / total_entities) * 100
                # Limit entity lists for readability
                factor_data['entities'] = factor_data['entities'][:10]
        
        return risk_factors
    
    def _prepare_risk_heatmap_data(self, risk_scores: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Prepare data for risk heatmap visualization"""
        
        heatmap_data = []
        
        for entity_type, entities in risk_scores.items():
            if entity_type in ['users', 'roles', 'policies']:
                for entity_name, entity_data in entities.items():
                    heatmap_data.append({
                        'entity': entity_name,
                        'type': entity_type,
                        'score': entity_data.get('overall_score', 0.0),
                        'risk_level': entity_data.get('risk_level', 'low')
                    })
        
        # Sort by score (highest first)
        heatmap_data.sort(key=lambda x: x['score'], reverse=True)
        
        return heatmap_data[:50]  # Top 50 for visualization
    
    def _identify_anomaly_patterns(self, anomalies: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Identify patterns in anomalies"""
        
        patterns = []
        
        # Analyze outlier patterns
        outliers = anomalies.get('outliers', [])
        if outliers:
            outlier_features = {}
            for outlier in outliers[:20]:  # Sample first 20
                features = outlier.get('features', {})
                for feature, value in features.items():
                    if feature not in outlier_features:
                        outlier_features[feature] = []
                    outlier_features[feature].append(value)
            
            # Identify common features in outliers
            common_features = []
            for feature, values in outlier_features.items():
                if values and sum(values) / len(values) > 0.5:
                    common_features.append(feature)
            
            if common_features:
                patterns.append({
                    'pattern_type': 'outlier_common_features',
                    'description': f"Common features in outliers: {', '.join(common_features)}",
                    'count': len(outliers),
                    'risk_level': 'medium'
                })
        
        return patterns
    
    def _prepare_recommendations(self, risk_analysis: Dict[str, Any], 
                               llm_insights: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare recommendations section"""
        
        recommendations = {
            'immediate_actions': [],
            'short_term_actions': [],
            'long_term_actions': [],
            'security_improvements': [],
            'compliance_improvements': [],
            'operational_improvements': []
        }
        
        # Extract recommendations from various sources
        risk_scores = risk_analysis.get('risk_scores', {})
        anomalies = risk_analysis.get('anomalies', {})
        
        # Security recommendations
        security_insights = llm_insights.get('security_insights', {})
        security_recommendations = security_insights.get('security_recommendations', [])
        
        for rec in security_recommendations:
            priority = rec.get('priority', 'medium')
            category = rec.get('category', 'security')
            
            recommendation = {
                'title': rec.get('recommendation', ''),
                'description': rec.get('rationale', ''),
                'priority': priority,
                'category': category,
                'source': 'security_analysis'
            }
            
            if priority == 'critical':
                recommendations['immediate_actions'].append(recommendation)
            elif priority == 'high':
                recommendations['short_term_actions'].append(recommendation)
            else:
                recommendations['long_term_actions'].append(recommendation)
            
            if category == 'security':
                recommendations['security_improvements'].append(recommendation)
        
        # Compliance recommendations
        compliance_analysis = llm_insights.get('compliance_analysis', {})
        improvement_areas = compliance_analysis.get('improvement_areas', [])
        
        for area in improvement_areas:
            priority = area.get('priority', 'medium')
            actions = area.get('actions', [])
            
            for action in actions:
                recommendation = {
                    'title': f"Improve {area.get('area', 'compliance')}",
                    'description': action,
                    'priority': priority,
                    'category': 'compliance',
                    'source': 'compliance_analysis'
                }
                
                if priority == 'high':
                    recommendations['short_term_actions'].append(recommendation)
                else:
                    recommendations['long_term_actions'].append(recommendation)
                
                recommendations['compliance_improvements'].append(recommendation)
        
        # Risk-based recommendations
        for entity_type, entities in risk_scores.items():
            if entity_type in ['users', 'roles', 'policies']:
                for entity_name, entity_data in entities.items():
                    entity_recommendations = entity_data.get('recommendations', [])
                    
                    for rec in entity_recommendations:
                        recommendation = {
                            'title': f"{entity_type.title()}: {entity_name}",
                            'description': rec,
                            'priority': 'medium',
                            'category': 'risk_mitigation',
                            'source': 'risk_analysis',
                            'entity': entity_name,
                            'entity_type': entity_type
                        }
                        
                        recommendations['operational_improvements'].append(recommendation)
        
        # Limit recommendations for readability
        for category in recommendations:
            recommendations[category] = recommendations[category][:10]
        
        return recommendations
    
    def _prepare_appendices(self, risk_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare appendices section"""
        
        return {
            'technical_details': {
                'methodology': 'Automated IAM scanning with ML-based risk analysis',
                'data_sources': ['AWS IAM API', 'CloudTrail logs', 'Policy documents'],
                'analysis_period': 'Last 90 days',
                'tools_used': ['Python', 'scikit-learn', 'NetworkX', 'OpenAI GPT']
            },
            'glossary': {
                'Risk Score': 'Numerical representation (0-1) of entity risk level',
                'Anomaly': 'Statistical deviation from normal permission patterns',
                'Compliance Score': 'Adherence to security standards (SOC2, ISO27001, NIST)',
                'Risk Factors': 'Specific contributors to overall risk score'
            },
            'data_tables': {
                'risk_score_distribution': self._prepare_risk_score_table(risk_analysis),
                'anomaly_summary': self._prepare_anomaly_summary_table(risk_analysis),
                'compliance_metrics': self._prepare_compliance_metrics_table(risk_analysis)
            }
        }
    
    def _prepare_risk_score_table(self, risk_analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Prepare risk score distribution table"""
        
        risk_scores = risk_analysis.get('risk_scores', {})
        table_data = []
        
        for entity_type, entities in risk_scores.items():
            if entity_type in ['users', 'roles', 'policies']:
                for entity_name, entity_data in entities.items():
                    table_data.append({
                        'entity': entity_name,
                        'type': entity_type,
                        'overall_score': entity_data.get('overall_score', 0.0),
                        'risk_level': entity_data.get('risk_level', 'low'),
                        'admin_access': entity_data.get('risk_factors', {}).get('admin_access', 0.0),
                        'wildcard_permissions': entity_data.get('risk_factors', {}).get('wildcard_permissions', 0.0),
                        'unused_account': entity_data.get('risk_factors', {}).get('unused_account', 0.0)
                    })
        
        # Sort by score (highest first)
        table_data.sort(key=lambda x: x['overall_score'], reverse=True)
        
        return table_data[:20]  # Top 20 for table
    
    def _prepare_anomaly_summary_table(self, risk_analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Prepare anomaly summary table"""
        
        anomalies = risk_analysis.get('anomalies', {})
        anomaly_summary = anomalies.get('anomaly_summary', {})
        
        table_data = []
        
        # Outliers
        for outlier in anomalies.get('outliers', [])[:10]:
            table_data.append({
                'entity': outlier.get('entity', ''),
                'type': 'Statistical Outlier',
                'risk_level': outlier.get('risk_level', 'medium'),
                'description': outlier.get('description', ''),
                'score': outlier.get('outlier_score', 0.0)
            })
        
        # Permission anomalies
        for anomaly in anomalies.get('permission_anomalies', [])[:10]:
            table_data.append({
                'entity': anomaly.get('entity', ''),
                'type': anomaly.get('type', ''),
                'risk_level': anomaly.get('risk_level', 'low'),
                'description': anomaly.get('description', ''),
                'score': 'N/A'
            })
        
        return table_data
    
    def _prepare_compliance_metrics_table(self, risk_analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Prepare compliance metrics table"""
        
        llm_insights = risk_analysis.get('anomalies', {}).get('llm_insights', {})
        compliance_analysis = llm_insights.get('compliance_analysis', {})
        
        table_data = []
        
        # Compliance scores
        compliance_scores = compliance_analysis.get('compliance_score', {})
        for standard, score in compliance_scores.get('by_standard', {}).items():
            table_data.append({
                'metric': f'{standard} Compliance Score',
                'value': f"{score:.1%}",
                'status': 'Good' if score >= 0.8 else 'Needs Improvement' if score >= 0.6 else 'Poor',
                'target': '≥ 80%'
            })
        
        return table_data
    
    def _generate_html_report(self, report_data: Dict[str, Any]) -> str:
        """Generate HTML report using template"""
        
        template_str = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ report_data.report_metadata.title }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; }
        .header { text-align: center; border-bottom: 2px solid #333; padding-bottom: 20px; margin-bottom: 30px; }
        .section { margin-bottom: 40px; }
        .section h2 { color: #2c3e50; border-bottom: 1px solid #ddd; padding-bottom: 10px; }
        .metric-card { background: #f8f9fa; border: 1px solid #dee2e6; border-radius: 8px; padding: 20px; margin: 10px 0; }
        .risk-high { color: #dc3545; font-weight: bold; }
        .risk-medium { color: #fd7e14; font-weight: bold; }
        .risk-low { color: #28a745; font-weight: bold; }
        .compliance-good { color: #28a745; }
        .compliance-warning { color: #fd7e14; }
        .compliance-poor { color: #dc3545; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #f2f2f2; }
        .recommendation { background: #e7f3ff; border-left: 4px solid #007bff; padding: 15px; margin: 10px 0; }
        .priority-critical { border-left-color: #dc3545; }
        .priority-high { border-left-color: #fd7e14; }
        .priority-medium { border-left-color: #ffc107; }
        .priority-low { border-left-color: #28a745; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ report_data.report_metadata.title }}</h1>
        <p>Generated: {{ report_data.report_metadata.generated_at[:10] }}</p>
        <p>Period: {{ report_data.report_metadata.period }}</p>
        <p>Standards: {{ report_data.report_metadata.standards | join(', ') }}</p>
    </div>

    <div class="section">
        <h2>Executive Summary</h2>
        <div class="summary-grid">
            <div class="metric-card">
                <h3>Overall Compliance</h3>
                <p class="{{ 'compliance-good' if report_data.compliance_metrics.compliance_scores.Overall >= 0.8 else 'compliance-warning' if report_data.compliance_metrics.compliance_scores.Overall >= 0.6 else 'compliance-poor' }}">
                    {{ "%.1f%%"|format(report_data.compliance_metrics.compliance_scores.Overall * 100) }}
                </p>
                <p>{{ report_data.compliance_metrics.compliance_status }}</p>
            </div>
            <div class="metric-card">
                <h3>Total Entities Assessed</h3>
                <p>{{ report_data.compliance_metrics.total_entities_assessed }}</p>
            </div>
            <div class="metric-card">
                <h3>High-Risk Entities</h3>
                <p class="risk-high">{{ report_data.compliance_metrics.high_risk_count }}</p>
            </div>
            <div class="metric-card">
                <h3>SOC2 Score</h3>
                <p>{{ "%.1f%%"|format(report_data.compliance_metrics.compliance_scores.SOC2 * 100) }}</p>
            </div>
        </div>
        
        <h3>Key Findings</h3>
        <ul>
        {% for finding in report_data.executive_summary.key_findings %}
            <li>{{ finding }}</li>
        {% endfor %}
        </ul>
        
        <h3>Priority Actions</h3>
        <ul>
        {% for action in report_data.executive_summary.priority_actions %}
            <li>{{ action }}</li>
        {% endfor %}
        </ul>
    </div>

    <div class="section">
        <h2>Compliance Metrics</h2>
        <div class="summary-grid">
            <div class="metric-card">
                <h3>SOC2 Compliance</h3>
                <p>{{ "%.1f%%"|format(report_data.compliance_metrics.compliance_scores.SOC2 * 100) }}</p>
            </div>
            <div class="metric-card">
                <h3>ISO27001 Compliance</h3>
                <p>{{ "%.1f%%"|format(report_data.compliance_metrics.compliance_scores.ISO27001 * 100) }}</p>
            </div>
            <div class="metric-card">
                <h3>NIST Compliance</h3>
                <p>{{ "%.1f%%"|format(report_data.compliance_metrics.compliance_scores.NIST * 100) }}</p>
            </div>
        </div>
        
        <h3>Risk Distribution</h3>
        <ul>
        {% for level, count in report_data.compliance_metrics.risk_distribution.items() %}
            <li class="risk-{{ level }}">{{ level.title() }}: {{ count }}</li>
        {% endfor %}
        </ul>
    </div>

    <div class="section">
        <h2>Recommendations</h2>
        
        <h3>Immediate Actions</h3>
        {% for rec in report_data.recommendations.immediate_actions %}
        <div class="recommendation priority-{{ rec.priority }}">
            <h4>{{ rec.title }}</h4>
            <p>{{ rec.description }}</p>
            <p><strong>Priority:</strong> {{ rec.priority.title() }}</p>
        </div>
        {% endfor %}
        
        <h3>Security Improvements</h3>
        {% for rec in report_data.recommendations.security_improvements[:5] %}
        <div class="recommendation">
            <h4>{{ rec.title }}</h4>
            <p>{{ rec.description }}</p>
        </div>
        {% endfor %}
        
        <h3>Compliance Improvements</h3>
        {% for rec in report_data.recommendations.compliance_improvements[:5] %}
        <div class="recommendation">
            <h4>{{ rec.title }}</h4>
            <p>{{ rec.description }}</p>
        </div>
        {% endfor %}
    </div>

    <div class="section">
        <h2>Detailed Findings</h2>
        
        <h3>Highest Risk Entities</h3>
        {% for entity_type, entities in report_data.detailed_findings.risk_analysis.highest_risk_entities.items() %}
        <h4>{{ entity_type.title() }}</h4>
        <table>
            <tr>
                <th>Entity</th>
                <th>Score</th>
                <th>Risk Level</th>
            </tr>
        {% for entity in entities[:5] %}
            <tr>
                <td>{{ entity.entity }}</td>
                <td>{{ "%.3f"|format(entity.score) }}</td>
                <td class="risk-{{ entity.risk_level }}">{{ entity.risk_level.title() }}</td>
            </tr>
        {% endfor %}
        </table>
        {% endfor %}
        
        <h3>Security Issues</h3>
        {% if report_data.detailed_findings.security_analysis.critical_issues %}
        <table>
            <tr>
                <th>Issue</th>
                <th>Severity</th>
                <th>Affected Entities</th>
            </tr>
        {% for issue in report_data.detailed_findings.security_analysis.critical_issues[:5] %}
            <tr>
                <td>{{ issue.issue }}</td>
                <td class="risk-{{ issue.severity }}">{{ issue.severity.title() }}</td>
                <td>{{ issue.affected_entities | join(', ') }}</td>
            </tr>
        {% endfor %}
        </table>
        {% else %}
        <p>No critical security issues identified.</p>
        {% endif %}
    </div>

    <div class="section">
        <h2>Appendices</h2>
        
        <h3>Methodology</h3>
        <p>{{ report_data.appendices.technical_details.methodology }}</p>
        <p><strong>Data Sources:</strong> {{ report_data.appendices.technical_details.data_sources | join(', ') }}</p>
        <p><strong>Tools Used:</strong> {{ report_data.appendices.technical_details.tools_used | join(', ') }}</p>
        
        <h3>Glossary</h3>
        <table>
            <tr>
                <th>Term</th>
                <th>Definition</th>
            </tr>
        {% for term, definition in report_data.appendices.glossary.items() %}
            <tr>
                <td>{{ term }}</td>
                <td>{{ definition }}</td>
            </tr>
        {% endfor %}
        </table>
    </div>

    <div style="text-align: center; margin-top: 50px; padding-top: 20px; border-top: 1px solid #ddd;">
        <p><em>Generated by Autonomous Access Review Agent (IGA Agent)</em></p>
        <p><em>Report Version: {{ report_data.report_metadata.version }}</em></p>
    </div>
</body>
</html>
        """
        
        template = Template(template_str)
        return template.render(report_data=report_data)
