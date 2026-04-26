"""
LLM Reasoner Module
Uses OpenAI GPT for advanced permission analysis and reasoning
"""

import openai
import json
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
import asyncio

logger = logging.getLogger(__name__)

class LLMReasoner:
    """Uses LLM for advanced permission analysis and reasoning"""
    
    def __init__(self, api_key: str, model: str = "gpt-4"):
        """Initialize LLM reasoner with OpenAI credentials"""
        self.client = openai.OpenAI(api_key=api_key)
        self.model = model
        self.logger = logging.getLogger(__name__)
    
    async def analyze_permissions(self, scan_results: Dict[str, Any], 
                                risk_scores: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform LLM-based analysis of permissions and risks
        Returns insights, patterns, and recommendations
        """
        try:
            self.logger.info("Starting LLM-based permission analysis")
            
            # Prepare analysis context
            analysis_context = self._prepare_analysis_context(scan_results, risk_scores)
            
            # Perform different types of analysis
            security_insights = await self._analyze_security_patterns(analysis_context)
            compliance_analysis = await self._analyze_compliance_gaps(analysis_context)
            optimization_suggestions = await self._analyze_optimization_opportunities(analysis_context)
            risk_reasoning = await self._analyze_risk_reasoning(analysis_context)
            
            # Compile LLM analysis
            llm_analysis = {
                'analysis_timestamp': datetime.utcnow().isoformat(),
                'security_insights': security_insights,
                'compliance_analysis': compliance_analysis,
                'optimization_suggestions': optimization_suggestions,
                'risk_reasoning': risk_reasoning,
                'summary_recommendations': self._generate_summary_recommendations(
                    security_insights, compliance_analysis, optimization_suggestions, risk_reasoning
                )
            }
            
            self.logger.info("LLM analysis completed successfully")
            return llm_analysis
            
        except Exception as e:
            self.logger.error(f"Error during LLM analysis: {str(e)}")
            # Return fallback analysis
            return self._generate_fallback_analysis(scan_results, risk_scores)
    
    def _prepare_analysis_context(self, scan_results: Dict[str, Any], 
                                 risk_scores: Dict[str, Any]) -> str:
        """Prepare context for LLM analysis"""
        context_parts = []
        
        # Summary statistics
        context_parts.append("## IAM Environment Summary")
        context_parts.append(f"- Total Users: {scan_results.get('total_users', 0)}")
        context_parts.append(f"- Total Roles: {scan_results.get('total_roles', 0)}")
        context_parts.append(f"- Total Policies: {scan_results.get('total_policies', 0)}")
        context_parts.append(f"- High Risk Entities: {len(scan_results.get('high_risk_entities', {}).get('users', []))}")
        
        # High-risk entities
        high_risk = scan_results.get('high_risk_entities', {})
        if high_risk.get('users') or high_risk.get('roles') or high_risk.get('policies'):
            context_parts.append("\n## High-Risk Entities")
            if high_risk.get('users'):
                context_parts.append(f"- High-Risk Users: {', '.join(high_risk['users'][:5])}")
            if high_risk.get('roles'):
                context_parts.append(f"- High-Risk Roles: {', '.join(high_risk['roles'][:5])}")
            if high_risk.get('policies'):
                context_parts.append(f"- High-Risk Policies: {', '.join(high_risk['policies'][:5])}")
        
        # Risk score distribution
        if 'risk_distribution' in risk_scores:
            context_parts.append("\n## Risk Distribution")
            for level, count in risk_scores['risk_distribution'].items():
                context_parts.append(f"- {level.title()} Risk: {count}")
        
        # Sample user permissions (limited to avoid token limits)
        users = scan_results.get('users', [])[:3]
        if users:
            context_parts.append("\n## Sample User Permissions")
            for user in users:
                context_parts.append(f"### {user['user_name']}")
                context_parts.append(f"- Attached Policies: {len(user['attached_policies'])}")
                context_parts.append(f"- Inline Policies: {len(user['inline_policies'])}")
                context_parts.append(f"- Groups: {', '.join(user['groups'][:3])}")
                
                # Sample policy details
                for policy in user['attached_policies'][:2]:
                    policy_name = policy.get('PolicyName', 'Unknown')
                    context_parts.append(f"  - Policy: {policy_name}")
        
        # Sample role permissions
        roles = scan_results.get('roles', [])[:3]
        if roles:
            context_parts.append("\n## Sample Role Permissions")
            for role in roles:
                context_parts.append(f"### {role['role_name']}")
                context_parts.append(f"- Attached Policies: {len(role['attached_policies'])}")
                context_parts.append(f"- Inline Policies: {len(role['inline_policies'])}")
        
        return "\n".join(context_parts)
    
    async def _analyze_security_patterns(self, context: str) -> Dict[str, Any]:
        """Analyze security patterns using LLM"""
        prompt = f"""
        You are a cybersecurity expert specializing in AWS IAM security analysis. 
        Analyze the following IAM environment and identify security patterns, potential vulnerabilities, and security best practices violations.

        {context}

        Please provide a structured analysis with:
        1. Critical Security Issues (immediate attention required)
        2. Security Anti-Patterns (violations of security best practices)
        3. Privilege Escalation Risks
        4. Access Control Weaknesses
        5. Security Recommendations (prioritized by severity)

        Format your response as JSON with the following structure:
        {{
            "critical_issues": [
                {{
                    "issue": "description",
                    "severity": "critical|high|medium|low",
                    "affected_entities": ["entity1", "entity2"],
                    "explanation": "detailed explanation",
                    "immediate_action": "recommended immediate action"
                }}
            ],
            "anti_patterns": [
                {{
                    "pattern": "anti-pattern name",
                    "description": "description of the anti-pattern",
                    "risk_level": "high|medium|low",
                    "remediation": "how to fix"
                }}
            ],
            "privilege_escalation_risks": [
                {{
                    "risk": "description",
                    "path": "how escalation could occur",
                    "mitigation": "how to prevent"
                }}
            ],
            "access_control_weaknesses": [
                {{
                    "weakness": "description",
                    "impact": "potential impact",
                    "fix": "recommended fix"
                }}
            ],
            "security_recommendations": [
                {{
                    "recommendation": "actionable recommendation",
                    "priority": "critical|high|medium|low",
                    "category": "access_control|monitoring|governance|technical",
                    "rationale": "why this is important"
                }}
            ]
        }}
        """
        
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a cybersecurity expert specializing in AWS IAM security. Always respond with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3
            )
            
            content = response.choices[0].message.content
            # Clean up the response to ensure it's valid JSON
            content = content.strip()
            if content.startswith('```json'):
                content = content[7:]
            if content.endswith('```'):
                content = content[:-3]
            
            return json.loads(content)
            
        except Exception as e:
            self.logger.error(f"Error in security pattern analysis: {str(e)}")
            return self._generate_fallback_security_analysis()
    
    async def _analyze_compliance_gaps(self, context: str) -> Dict[str, Any]:
        """Analyze compliance gaps using LLM"""
        prompt = f"""
        You are a compliance expert specializing in cloud security standards (SOC2, ISO27001, NIST, etc.).
        Analyze the following IAM environment for compliance gaps and regulatory requirements.

        {context}

        Please analyze for:
        1. SOC2 Type II compliance gaps
        2. ISO27001 control failures
        3. NIST Cybersecurity Framework weaknesses
        4. GDPR data access concerns
        5. Industry-specific compliance requirements

        Format your response as JSON:
        {{
            "compliance_gaps": [
                {{
                    "standard": "SOC2|ISO27001|NIST|GDPR|Other",
                    "control": "specific control identifier",
                    "gap": "description of the gap",
                    "risk_level": "critical|high|medium|low",
                    "remediation": "how to address the gap",
                    "evidence_required": "what evidence needed for compliance"
                }}
            ],
            "audit_findings": [
                {{
                    "finding": "audit finding description",
                    "category": "access_control|monitoring|documentation|other",
                    "impact": "compliance impact",
                    "recommendation": "audit recommendation"
                }}
            ],
            "compliance_score": {{
                "overall": 0.0-1.0,
                "by_standard": {{
                    "SOC2": 0.0-1.0,
                    "ISO27001": 0.0-1.0,
                    "NIST": 0.0-1.0
                }}
            }},
            "improvement_areas": [
                {{
                    "area": "improvement area",
                    "priority": "high|medium|low",
                    "actions": ["action1", "action2"]
                }}
            ]
        }}
        """
        
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a compliance expert. Always respond with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2
            )
            
            content = response.choices[0].message.content
            content = content.strip()
            if content.startswith('```json'):
                content = content[7:]
            if content.endswith('```'):
                content = content[:-3]
            
            return json.loads(content)
            
        except Exception as e:
            self.logger.error(f"Error in compliance analysis: {str(e)}")
            return self._generate_fallback_compliance_analysis()
    
    async def _analyze_optimization_opportunities(self, context: str) -> Dict[str, Any]:
        """Analyze optimization opportunities using LLM"""
        prompt = f"""
        You are a cloud optimization expert specializing in IAM efficiency and cost optimization.
        Analyze the following IAM environment for optimization opportunities.

        {context}

        Please identify:
        1. Permission consolidation opportunities
        2. Unused policy cleanup
        3. Role optimization
        4. Group structure improvements
        5. Automation opportunities

        Format your response as JSON:
        {{
            "consolidation_opportunities": [
                {{
                    "opportunity": "description",
                    "entities": ["entity1", "entity2"],
                    "savings": "estimated savings/benefits",
                    "complexity": "low|medium|high",
                    "steps": ["step1", "step2"]
                }}
            ],
            "cleanup_candidates": [
                {{
                    "type": "policy|role|user|group",
                    "name": "entity name",
                    "reason": "why it can be cleaned up",
                    "impact": "impact of removal",
                    "confidence": 0.0-1.0
                }}
            ],
            "optimization_recommendations": [
                {{
                    "recommendation": "specific recommendation",
                    "category": "structure|permissions|automation|monitoring",
                    "benefit": "expected benefit",
                    "effort": "low|medium|high",
                    "priority": "high|medium|low"
                }}
            ],
            "automation_suggestions": [
                {{
                    "process": "process to automate",
                    "benefits": ["benefit1", "benefit2"],
                    "implementation": "implementation approach",
                    "tools": ["tool1", "tool2"]
                }}
            ]
        }}
        """
        
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a cloud optimization expert. Always respond with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3
            )
            
            content = response.choices[0].message.content
            content = content.strip()
            if content.startswith('```json'):
                content = content[7:]
            if content.endswith('```'):
                content = content[:-3]
            
            return json.loads(content)
            
        except Exception as e:
            self.logger.error(f"Error in optimization analysis: {str(e)}")
            return self._generate_fallback_optimization_analysis()
    
    async def _analyze_risk_reasoning(self, context: str) -> Dict[str, Any]:
        """Analyze risk reasoning and explanations using LLM"""
        prompt = f"""
        You are a risk assessment expert specializing in cloud security risk analysis.
        Analyze the following IAM environment and provide detailed risk reasoning.

        {context}

        Please provide:
        1. Risk factor analysis
        2. Business impact assessment
        3. Threat landscape evaluation
        4. Risk mitigation strategies
        5. Risk tolerance recommendations

        Format your response as JSON:
        {{
            "risk_factors": [
                {{
                    "factor": "risk factor name",
                    "description": "detailed description",
                    "likelihood": "low|medium|high",
                    "impact": "low|medium|high",
                    "risk_score": 0.0-1.0,
                    "mitigation": "mitigation strategy"
                }}
            ],
            "business_impact": [
                {{
                    "area": "business area",
                    "potential_impact": "impact description",
                    "financial_risk": "estimated financial impact",
                    "operational_risk": "operational impact",
                    "reputational_risk": "reputational impact"
                }}
            ],
            "threat_assessment": [
                {{
                    "threat": "threat description",
                    "vector": "attack vector",
                    "likelihood": "low|medium|high",
                    "controls": ["existing controls"],
                    "gaps": ["control gaps"]
                }}
            ],
            "mitigation_strategies": [
                {{
                    "strategy": "mitigation strategy",
                    "target_risks": ["risk1", "risk2"],
                    "implementation": "implementation approach",
                    "timeline": "estimated timeline",
                    "cost": "estimated cost",
                    "effectiveness": 0.0-1.0
                }}
            ],
            "risk_tolerance": {{
                "current_level": "low|medium|high",
                "recommended_level": "low|medium|high",
                "justification": "reasoning for recommendation",
                "monitoring_requirements": ["requirement1", "requirement2"]
            }}
        }}
        """
        
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a risk assessment expert. Always respond with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2
            )
            
            content = response.choices[0].message.content
            content = content.strip()
            if content.startswith('```json'):
                content = content[7:]
            if content.endswith('```'):
                content = content[:-3]
            
            return json.loads(content)
            
        except Exception as e:
            self.logger.error(f"Error in risk reasoning analysis: {str(e)}")
            return self._generate_fallback_risk_analysis()
    
    def _generate_summary_recommendations(self, security_insights: Dict[str, Any],
                                        compliance_analysis: Dict[str, Any],
                                        optimization_suggestions: Dict[str, Any],
                                        risk_reasoning: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Generate summary recommendations from all analyses"""
        recommendations = []
        
        # Security recommendations
        if 'security_recommendations' in security_insights:
            for rec in security_insights['security_recommendations']:
                recommendations.append({
                    'category': 'security',
                    'recommendation': rec.get('recommendation', ''),
                    'priority': rec.get('priority', 'medium'),
                    'rationale': rec.get('rationale', ''),
                    'source': 'security_analysis'
                })
        
        # Compliance recommendations
        if 'improvement_areas' in compliance_analysis:
            for area in compliance_analysis['improvement_areas']:
                recommendations.append({
                    'category': 'compliance',
                    'recommendation': f"Improve {area.get('area', 'compliance area')}",
                    'priority': area.get('priority', 'medium'),
                    'rationale': f"Compliance improvement priority: {area.get('priority', 'medium')}",
                    'source': 'compliance_analysis',
                    'actions': area.get('actions', [])
                })
        
        # Optimization recommendations
        if 'optimization_recommendations' in optimization_suggestions:
            for rec in optimization_suggestions['optimization_recommendations']:
                recommendations.append({
                    'category': 'optimization',
                    'recommendation': rec.get('recommendation', ''),
                    'priority': rec.get('priority', 'medium'),
                    'rationale': rec.get('benefit', ''),
                    'source': 'optimization_analysis',
                    'effort': rec.get('effort', 'medium')
                })
        
        # Risk mitigation recommendations
        if 'mitigation_strategies' in risk_reasoning:
            for strategy in risk_reasoning['mitigation_strategies']:
                recommendations.append({
                    'category': 'risk_mitigation',
                    'recommendation': strategy.get('strategy', ''),
                    'priority': 'high' if strategy.get('effectiveness', 0) > 0.7 else 'medium',
                    'rationale': f"Risk mitigation with {strategy.get('effectiveness', 0):.1%} effectiveness",
                    'source': 'risk_analysis',
                    'timeline': strategy.get('timeline', ''),
                    'cost': strategy.get('cost', '')
                })
        
        # Sort by priority
        priority_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        recommendations.sort(key=lambda x: priority_order.get(x.get('priority', 'medium'), 2))
        
        return recommendations[:10]  # Return top 10 recommendations
    
    def _generate_fallback_analysis(self, scan_results: Dict[str, Any], 
                                  risk_scores: Dict[str, Any]) -> Dict[str, Any]:
        """Generate fallback analysis when LLM is unavailable"""
        return {
            'analysis_timestamp': datetime.utcnow().isoformat(),
            'security_insights': self._generate_fallback_security_analysis(),
            'compliance_analysis': self._generate_fallback_compliance_analysis(),
            'optimization_suggestions': self._generate_fallback_optimization_analysis(),
            'risk_reasoning': self._generate_fallback_risk_analysis(),
            'summary_recommendations': [
                {
                    'category': 'general',
                    'recommendation': 'Review high-risk entities identified in the scan',
                    'priority': 'high',
                    'rationale': 'Automated analysis identified high-risk entities',
                    'source': 'fallback_analysis'
                }
            ],
            'fallback_mode': True,
            'note': 'LLM analysis unavailable - using rule-based analysis'
        }
    
    def _generate_fallback_security_analysis(self) -> Dict[str, Any]:
        """Generate fallback security analysis"""
        return {
            'critical_issues': [
                {
                    'issue': 'LLM analysis unavailable',
                    'severity': 'medium',
                    'affected_entities': ['all'],
                    'explanation': 'LLM service is unavailable for detailed analysis',
                    'immediate_action': 'Configure LLM API credentials for enhanced analysis'
                }
            ],
            'anti_patterns': [],
            'privilege_escalation_risks': [],
            'access_control_weaknesses': [],
            'security_recommendations': [
                {
                    'recommendation': 'Configure OpenAI API key for enhanced security analysis',
                    'priority': 'medium',
                    'category': 'configuration',
                    'rationale': 'LLM analysis provides deeper security insights'
                }
            ]
        }
    
    def _generate_fallback_compliance_analysis(self) -> Dict[str, Any]:
        """Generate fallback compliance analysis"""
        return {
            'compliance_gaps': [],
            'audit_findings': [
                {
                    'finding': 'LLM compliance analysis unavailable',
                    'category': 'analysis',
                    'impact': 'Limited compliance insights',
                    'recommendation': 'Configure LLM service for detailed compliance analysis'
                }
            ],
            'compliance_score': {
                'overall': 0.5,
                'by_standard': {
                    'SOC2': 0.5,
                    'ISO27001': 0.5,
                    'NIST': 0.5
                }
            },
            'improvement_areas': []
        }
    
    def _generate_fallback_optimization_analysis(self) -> Dict[str, Any]:
        """Generate fallback optimization analysis"""
        return {
            'consolidation_opportunities': [],
            'cleanup_candidates': [],
            'optimization_recommendations': [
                {
                    'recommendation': 'Enable LLM analysis for optimization insights',
                    'category': 'configuration',
                    'benefit': 'Enhanced optimization recommendations',
                    'effort': 'low',
                    'priority': 'medium'
                }
            ],
            'automation_suggestions': []
        }
    
    def _generate_fallback_risk_analysis(self) -> Dict[str, Any]:
        """Generate fallback risk analysis"""
        return {
            'risk_factors': [
                {
                    'factor': 'Limited risk analysis',
                    'description': 'LLM risk analysis unavailable',
                    'likelihood': 'low',
                    'impact': 'medium',
                    'risk_score': 0.3,
                    'mitigation': 'Configure LLM service for enhanced risk analysis'
                }
            ],
            'business_impact': [],
            'threat_assessment': [],
            'mitigation_strategies': [],
            'risk_tolerance': {
                'current_level': 'medium',
                'recommended_level': 'medium',
                'justification': 'Insufficient data for detailed assessment',
                'monitoring_requirements': ['Configure monitoring', 'Enable LLM analysis']
            }
        }
