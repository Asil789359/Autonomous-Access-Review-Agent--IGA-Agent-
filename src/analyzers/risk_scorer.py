"""
Risk Scoring Module
Calculates risk scores for IAM entities based on various factors
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Any, Tuple
from datetime import datetime, timedelta
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)

class RiskScorer:
    """Calculates risk scores for IAM entities"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            'high_risk_threshold': 0.8,
            'medium_risk_threshold': 0.5,
            'unused_permission_days': 90,
            'admin_access_weight': 0.3,
            'wildcard_permission_weight': 0.4,
            'unused_account_weight': 0.2,
            'cross_account_weight': 0.1
        }
        self.logger = logging.getLogger(__name__)
    
    def calculate_risk_scores(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate comprehensive risk scores for all IAM entities
        Returns risk scores with detailed breakdown
        """
        try:
            self.logger.info("Calculating risk scores for IAM entities")
            
            risk_scores = {
                'users': {},
                'roles': {},
                'policies': {},
                'overall_risk_metrics': {}
            }
            
            # Calculate user risk scores
            for user in scan_results.get('users', []):
                user_risk = self._calculate_user_risk(user, scan_results)
                risk_scores['users'][user['user_name']] = user_risk
            
            # Calculate role risk scores
            for role in scan_results.get('roles', []):
                role_risk = self._calculate_role_risk(role, scan_results)
                risk_scores['roles'][role['role_name']] = role_risk
            
            # Calculate policy risk scores
            for policy in scan_results.get('policies', []):
                policy_risk = self._calculate_policy_risk(policy, scan_results)
                risk_scores['policies'][policy['policy_name']] = policy_risk
            
            # Calculate overall risk metrics
            risk_scores['overall_risk_metrics'] = self._calculate_overall_risk_metrics(risk_scores)
            
            self.logger.info("Risk score calculation completed")
            return risk_scores
            
        except Exception as e:
            self.logger.error(f"Error calculating risk scores: {str(e)}")
            raise
    
    def _calculate_user_risk(self, user: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate risk score for a specific user"""
        risk_factors = {}
        
        # Factor 1: Admin access risk
        admin_risk = self._calculate_admin_access_risk(
            user['attached_policies'] + user['inline_policies']
        )
        risk_factors['admin_access'] = admin_risk
        
        # Factor 2: Wildcard permission risk
        wildcard_risk = self._calculate_wildcard_permission_risk(
            user['attached_policies'] + user['inline_policies']
        )
        risk_factors['wildcard_permissions'] = wildcard_risk
        
        # Factor 3: Unused account risk
        unused_risk = self._calculate_unused_account_risk(
            user.get('password_last_used')
        )
        risk_factors['unused_account'] = unused_risk
        
        # Factor 4: Permission count risk
        permission_count_risk = self._calculate_permission_count_risk(
            len(user['attached_policies']) + len(user['inline_policies'])
        )
        risk_factors['permission_count'] = permission_count_risk
        
        # Factor 5: Group membership risk
        group_risk = self._calculate_group_membership_risk(user['groups'], scan_results)
        risk_factors['group_membership'] = group_risk
        
        # Factor 6: Account age risk
        age_risk = self._calculate_account_age_risk(user['create_date'])
        risk_factors['account_age'] = age_risk
        
        # Factor 7: Permission diversity risk
        diversity_risk = self._calculate_permission_diversity_risk(
            user['attached_policies'] + user['inline_policies']
        )
        risk_factors['permission_diversity'] = diversity_risk
        
        # Factor 8: Cross-account access risk
        cross_account_risk = self._calculate_cross_account_risk(
            user['attached_policies'] + user['inline_policies']
        )
        risk_factors['cross_account_access'] = cross_account_risk
        
        # Calculate weighted overall score
        weights = {
            'admin_access': self.config['admin_access_weight'],
            'wildcard_permissions': self.config['wildcard_permission_weight'],
            'unused_account': self.config['unused_account_weight'],
            'cross_account_access': self.config['cross_account_weight'],
            'permission_count': 0.15,
            'group_membership': 0.1,
            'account_age': 0.05,
            'permission_diversity': 0.05
        }
        
        overall_score = sum(
            risk_factors[factor] * weights.get(factor, 0)
            for factor in risk_factors
        )
        
        # Determine risk level
        risk_level = self._determine_risk_level(overall_score)
        
        return {
            'overall_score': round(overall_score, 3),
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'weights_used': weights,
            'analysis_timestamp': datetime.utcnow().isoformat(),
            'recommendations': self._generate_user_recommendations(risk_factors, overall_score)
        }
    
    def _calculate_role_risk(self, role: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate risk score for a specific role"""
        risk_factors = {}
        
        # Factor 1: Admin access risk
        admin_risk = self._calculate_admin_access_risk(
            role['attached_policies'] + role['inline_policies']
        )
        risk_factors['admin_access'] = admin_risk
        
        # Factor 2: Wildcard permission risk
        wildcard_risk = self._calculate_wildcard_permission_risk(
            role['attached_policies'] + role['inline_policies']
        )
        risk_factors['wildcard_permissions'] = wildcard_risk
        
        # Factor 3: Permission count risk
        permission_count_risk = self._calculate_permission_count_risk(
            len(role['attached_policies']) + len(role['inline_policies'])
        )
        risk_factors['permission_count'] = permission_count_risk
        
        # Factor 4: Assume role policy risk
        assume_role_risk = self._calculate_assume_role_policy_risk(role['assume_role_policy'])
        risk_factors['assume_role_policy'] = assume_role_risk
        
        # Factor 5: Permission diversity risk
        diversity_risk = self._calculate_permission_diversity_risk(
            role['attached_policies'] + role['inline_policies']
        )
        risk_factors['permission_diversity'] = diversity_risk
        
        # Factor 6: Cross-account access risk
        cross_account_risk = self._calculate_cross_account_risk(
            role['attached_policies'] + role['inline_policies']
        )
        risk_factors['cross_account_access'] = cross_account_risk
        
        # Calculate weighted overall score
        weights = {
            'admin_access': 0.3,
            'wildcard_permissions': 0.3,
            'assume_role_policy': 0.2,
            'cross_account_access': 0.1,
            'permission_count': 0.05,
            'permission_diversity': 0.05
        }
        
        overall_score = sum(
            risk_factors[factor] * weights.get(factor, 0)
            for factor in risk_factors
        )
        
        risk_level = self._determine_risk_level(overall_score)
        
        return {
            'overall_score': round(overall_score, 3),
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'weights_used': weights,
            'analysis_timestamp': datetime.utcnow().isoformat(),
            'recommendations': self._generate_role_recommendations(risk_factors, overall_score)
        }
    
    def _calculate_policy_risk(self, policy: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate risk score for a specific policy"""
        risk_factors = {}
        
        # Factor 1: Wildcard permission risk
        wildcard_risk = self._calculate_policy_wildcard_risk(policy['policy_document'])
        risk_factors['wildcard_permissions'] = wildcard_risk
        
        # Factor 2: Administrative actions risk
        admin_actions_risk = self._calculate_admin_actions_risk(policy['policy_document'])
        risk_factors['admin_actions'] = admin_actions_risk
        
        # Factor 3: Resource scope risk
        resource_scope_risk = self._calculate_resource_scope_risk(policy['policy_document'])
        risk_factors['resource_scope'] = resource_scope_risk
        
        # Factor 4: Permission complexity risk
        complexity_risk = self._calculate_policy_complexity_risk(policy['policy_document'])
        risk_factors['complexity'] = complexity_risk
        
        # Factor 5: Attachment count risk
        attachment_risk = self._calculate_attachment_count_risk(policy['attachment_count'])
        risk_factors['attachment_count'] = attachment_risk
        
        # Calculate weighted overall score
        weights = {
            'wildcard_permissions': 0.35,
            'admin_actions': 0.25,
            'resource_scope': 0.2,
            'complexity': 0.1,
            'attachment_count': 0.1
        }
        
        overall_score = sum(
            risk_factors[factor] * weights.get(factor, 0)
            for factor in risk_factors
        )
        
        risk_level = self._determine_risk_level(overall_score)
        
        return {
            'overall_score': round(overall_score, 3),
            'risk_level': risk_level,
            'risk_factors': risk_factors,
            'weights_used': weights,
            'analysis_timestamp': datetime.utcnow().isoformat(),
            'recommendations': self._generate_policy_recommendations(risk_factors, overall_score)
        }
    
    def _calculate_admin_access_risk(self, policies: List[Dict[str, Any]]) -> float:
        """Calculate risk from administrative access"""
        admin_keywords = [
            'admin', 'administrator', 'root', 'full', 'all', 'poweruser',
            'sudo', 'su', 'escalate', 'privilege'
        ]
        
        admin_score = 0.0
        total_policies = len(policies) if policies else 1
        
        for policy in policies:
            policy_score = 0.0
            policy_name = policy.get('PolicyName', '').lower()
            
            # Check policy name for admin keywords
            if any(keyword in policy_name for keyword in admin_keywords):
                policy_score += 0.5
            
            # Check policy document for admin permissions
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    for action in actions:
                        # High-risk admin actions
                        if any(admin_action in action.lower() for admin_action in [
                            'admin', 'createpolicy', 'deletepolicy', 'attachpolicy',
                            'detachpolicy', 'createrole', 'deleterole', 'passrole',
                            'updateassume', 'enable', 'disable', 'terminate',
                            'shutdown', 'reboot', 'delete*', '*'
                        ]):
                            policy_score += 0.8
                        elif '*' in action:
                            policy_score += 1.0
            
            admin_score += min(policy_score, 1.0)
        
        return min(admin_score / total_policies, 1.0)
    
    def _calculate_wildcard_permission_risk(self, policies: List[Dict[str, Any]]) -> float:
        """Calculate risk from wildcard permissions"""
        wildcard_score = 0.0
        total_policies = len(policies) if policies else 1
        
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            policy_wildcard_score = 0.0
            
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    resources = statement.get('Resource', [])
                    
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    # Wildcard in actions
                    if '*' in actions:
                        policy_wildcard_score += 1.0
                    else:
                        # Partial wildcards
                        for action in actions:
                            if '*' in action:
                                policy_wildcard_score += 0.6
                    
                    # Wildcard in resources
                    if '*' in resources:
                        policy_wildcard_score += 0.8
            
            wildcard_score += min(policy_wildcard_score, 1.0)
        
        return min(wildcard_score / total_policies, 1.0)
    
    def _calculate_unused_account_risk(self, password_last_used) -> float:
        """Calculate risk from unused account"""
        if password_last_used is None:
            return 1.0  # Never used - highest risk
        
        try:
            if isinstance(password_last_used, str):
                password_last_used = pd.to_datetime(password_last_used)
            
            days_unused = (datetime.utcnow() - password_last_used.replace(tzinfo=None)).days
            
            # Risk increases with days unused
            if days_unused <= 30:
                return 0.0
            elif days_unused <= 90:
                return 0.3
            elif days_unused <= 180:
                return 0.6
            elif days_unused <= 365:
                return 0.8
            else:
                return 1.0
                
        except:
            return 0.5  # Unable to determine - medium risk
    
    def _calculate_permission_count_risk(self, policy_count: int) -> float:
        """Calculate risk based on number of policies"""
        # Risk increases with policy count
        if policy_count <= 3:
            return 0.0
        elif policy_count <= 5:
            return 0.2
        elif policy_count <= 10:
            return 0.5
        elif policy_count <= 15:
            return 0.7
        else:
            return 1.0
    
    def _calculate_group_membership_risk(self, groups: List[str], scan_results: Dict[str, Any]) -> float:
        """Calculate risk from group memberships"""
        if not groups:
            return 0.0
        
        group_risk = 0.0
        all_groups = {group['GroupName']: group for group in scan_results.get('groups', [])}
        
        for group_name in groups:
            if group_name in all_groups:
                # Check if group has high-risk characteristics
                # This would require additional group policy analysis
                # For now, we'll use a simple heuristic based on group name
                group_name_lower = group_name.lower()
                if any(keyword in group_name_lower for keyword in ['admin', 'sudo', 'root', 'power']):
                    group_risk += 0.8
                elif any(keyword in group_name_lower for keyword in ['developer', 'engineer']):
                    group_risk += 0.4
                else:
                    group_risk += 0.2
        
        return min(group_risk / len(groups), 1.0) if groups else 0.0
    
    def _calculate_account_age_risk(self, create_date) -> float:
        """Calculate risk based on account age"""
        try:
            if isinstance(create_date, str):
                create_date = pd.to_datetime(create_date)
            
            account_age_days = (datetime.utcnow() - create_date.replace(tzinfo=None)).days
            
            # New accounts might be higher risk
            if account_age_days <= 7:
                return 0.6
            elif account_age_days <= 30:
                return 0.3
            elif account_age_days <= 90:
                return 0.1
            else:
                return 0.0  # Established accounts are lower risk
                
        except:
            return 0.3  # Unable to determine
    
    def _calculate_permission_diversity_risk(self, policies: List[Dict[str, Any]]) -> float:
        """Calculate risk based on diversity of permissions"""
        services = set()
        total_permissions = 0
        
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    for action in actions:
                        total_permissions += 1
                        if ':' in action:
                            service = action.split(':')[0]
                            services.add(service)
        
        if total_permissions == 0:
            return 0.0
        
        diversity_ratio = len(services) / max(total_permissions, 1)
        
        # Higher diversity can indicate over-privileged access
        if diversity_ratio <= 0.2:
            return 0.0
        elif diversity_ratio <= 0.4:
            return 0.3
        elif diversity_ratio <= 0.6:
            return 0.6
        else:
            return 1.0
    
    def _calculate_cross_account_risk(self, policies: List[Dict[str, Any]]) -> float:
        """Calculate risk from cross-account access"""
        cross_account_score = 0.0
        
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    # Check for cross-account resources
                    resources = statement.get('Resource', [])
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    for resource in resources:
                        if 'arn:aws:iam::' in resource and '::' in resource:
                            # Cross-account resource
                            cross_account_score += 0.8
                    
                    # Check for sts:AssumeRole
                    actions = statement.get('Action', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    if 'sts:AssumeRole' in actions:
                        cross_account_score += 0.6
        
        return min(cross_account_score, 1.0)
    
    def _calculate_assume_role_policy_risk(self, assume_role_policy: Dict[str, Any]) -> float:
        """Calculate risk from assume role policy"""
        if not assume_role_policy:
            return 0.0
        
        risk_score = 0.0
        
        for statement in assume_role_policy.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                principals = statement.get('Principal', {})
                
                # Wildcard principal is very risky
                if principals == '*' or principals.get('AWS') == '*':
                    risk_score += 1.0
                elif 'AWS' in principals:
                    aws_principals = principals['AWS']
                    if isinstance(aws_principals, str):
                        aws_principals = [aws_principals]
                    
                    # Multiple principals increase risk
                    risk_score += min(len(aws_principals) * 0.2, 0.8)
                
                # Check conditions
                conditions = statement.get('Condition', {})
                if conditions:
                    # Some conditions reduce risk
                    risk_score *= 0.8
        
        return min(risk_score, 1.0)
    
    def _calculate_policy_wildcard_risk(self, policy_document: Dict[str, Any]) -> float:
        """Calculate wildcard risk for policy document"""
        if not policy_document:
            return 0.0
        
        wildcard_score = 0.0
        statements = policy_document.get('Statement', [])
        
        for statement in statements:
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                resources = statement.get('Resource', [])
                
                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]
                
                # Action wildcards
                if '*' in actions:
                    wildcard_score += 1.0
                else:
                    for action in actions:
                        if '*' in action:
                            wildcard_score += 0.5
                
                # Resource wildcards
                if '*' in resources:
                    wildcard_score += 0.8
        
        return min(wildcard_score, 1.0)
    
    def _calculate_admin_actions_risk(self, policy_document: Dict[str, Any]) -> float:
        """Calculate admin actions risk for policy document"""
        if not policy_document:
            return 0.0
        
        admin_score = 0.0
        statements = policy_document.get('Statement', [])
        
        admin_actions = [
            'createpolicy', 'deletepolicy', 'attachpolicy', 'detachpolicy',
            'createrole', 'deleterole', 'passrole', 'updateassume',
            'enable', 'disable', 'terminate', 'shutdown', 'reboot',
            'delete*', 'create*', 'modify*', 'admin*'
        ]
        
        for statement in statements:
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]
                
                for action in actions:
                    for admin_action in admin_actions:
                        if admin_action.endswith('*'):
                            if action.startswith(admin_action[:-1]):
                                admin_score += 0.6
                        elif admin_action.startswith('*'):
                            if action.endswith(admin_action[1:]):
                                admin_score += 0.6
                        elif admin_action in action.lower():
                            admin_score += 0.8
        
        return min(admin_score, 1.0)
    
    def _calculate_resource_scope_risk(self, policy_document: Dict[str, Any]) -> float:
        """Calculate resource scope risk for policy document"""
        if not policy_document:
            return 0.0
        
        scope_risk = 0.0
        statements = policy_document.get('Statement', [])
        
        for statement in statements:
            if statement.get('Effect') == 'Allow':
                resources = statement.get('Resource', [])
                if isinstance(resources, str):
                    resources = [resources]
                
                for resource in resources:
                    # Wildcard resources are risky
                    if resource == '*':
                        scope_risk += 1.0
                    elif resource.endswith('/*'):
                        scope_risk += 0.6
                    elif '*' in resource:
                        scope_risk += 0.4
        
        return min(scope_risk, 1.0)
    
    def _calculate_policy_complexity_risk(self, policy_document: Dict[str, Any]) -> float:
        """Calculate complexity risk for policy document"""
        if not policy_document:
            return 0.0
        
        complexity_score = 0.0
        statements = policy_document.get('Statement', [])
        
        # More statements = more complex
        statement_count = len(statements)
        complexity_score += min(statement_count * 0.2, 0.6)
        
        for statement in statements:
            actions = statement.get('Action', [])
            resources = statement.get('Resource', [])
            conditions = statement.get('Condition', {})
            
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            
            # More actions/resources = more complex
            complexity_score += min(len(actions) * 0.05, 0.3)
            complexity_score += min(len(resources) * 0.05, 0.3)
            
            # Conditions add complexity
            if conditions:
                complexity_score += 0.2
        
        return min(complexity_score, 1.0)
    
    def _calculate_attachment_count_risk(self, attachment_count: int) -> float:
        """Calculate risk based on policy attachment count"""
        if attachment_count == 0:
            return 0.0  # Unused policy - low risk
        elif attachment_count <= 5:
            return 0.1
        elif attachment_count <= 10:
            return 0.3
        elif attachment_count <= 20:
            return 0.6
        else:
            return 1.0
    
    def _determine_risk_level(self, score: float) -> str:
        """Determine risk level from score"""
        if score >= self.config['high_risk_threshold']:
            return 'critical'
        elif score >= self.config['medium_risk_threshold']:
            return 'high'
        elif score >= 0.3:
            return 'medium'
        else:
            return 'low'
    
    def _generate_user_recommendations(self, risk_factors: Dict[str, float], overall_score: float) -> List[str]:
        """Generate recommendations for user risk reduction"""
        recommendations = []
        
        if risk_factors.get('admin_access', 0) > 0.7:
            recommendations.append("Review and restrict administrative permissions")
        
        if risk_factors.get('wildcard_permissions', 0) > 0.6:
            recommendations.append("Remove wildcard permissions and apply principle of least privilege")
        
        if risk_factors.get('unused_account', 0) > 0.8:
            recommendations.append("Consider disabling or removing unused account")
        
        if risk_factors.get('permission_count', 0) > 0.7:
            recommendations.append("Consolidate policies and remove unnecessary permissions")
        
        if risk_factors.get('cross_account_access', 0) > 0.6:
            recommendations.append("Review cross-account access permissions")
        
        return recommendations
    
    def _generate_role_recommendations(self, risk_factors: Dict[str, float], overall_score: float) -> List[str]:
        """Generate recommendations for role risk reduction"""
        recommendations = []
        
        if risk_factors.get('admin_access', 0) > 0.7:
            recommendations.append("Review role administrative permissions")
        
        if risk_factors.get('assume_role_policy', 0) > 0.8:
            recommendations.append("Restrict assume role policy principals")
        
        if risk_factors.get('wildcard_permissions', 0) > 0.6:
            recommendations.append("Remove wildcard permissions from role")
        
        return recommendations
    
    def _generate_policy_recommendations(self, risk_factors: Dict[str, float], overall_score: float) -> List[str]:
        """Generate recommendations for policy risk reduction"""
        recommendations = []
        
        if risk_factors.get('wildcard_permissions', 0) > 0.6:
            recommendations.append("Replace wildcard permissions with specific actions/resources")
        
        if risk_factors.get('admin_actions', 0) > 0.7:
            recommendations.append("Review and restrict administrative actions")
        
        if risk_factors.get('resource_scope', 0) > 0.6:
            recommendations.append("Limit resource scope to specific resources")
        
        if risk_factors.get('complexity', 0) > 0.7:
            recommendations.append("Simplify policy by breaking into smaller, focused policies")
        
        return recommendations
    
    def _calculate_overall_risk_metrics(self, risk_scores: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate overall risk metrics across all entities"""
        metrics = {
            'total_entities': 0,
            'risk_distribution': {'low': 0, 'medium': 0, 'high': 0, 'critical': 0},
            'average_risk_scores': {},
            'highest_risk_entities': {},
            'risk_trends': {}
        }
        
        # Count entities and risk distribution
        for entity_type, entities in risk_scores.items():
            if entity_type == 'overall_risk_metrics':
                continue
                
            metrics['total_entities'] += len(entities)
            
            entity_scores = []
            for entity_name, entity_data in entities.items():
                score = entity_data.get('overall_score', 0)
                risk_level = entity_data.get('risk_level', 'low')
                
                entity_scores.append(score)
                metrics['risk_distribution'][risk_level] += 1
                
                # Track highest risk entities
                if entity_type not in metrics['highest_risk_entities']:
                    metrics['highest_risk_entities'][entity_type] = []
                
                metrics['highest_risk_entities'][entity_type].append({
                    'entity': entity_name,
                    'score': score,
                    'risk_level': risk_level
                })
            
            # Calculate average score for entity type
            if entity_scores:
                metrics['average_risk_scores'][entity_type] = np.mean(entity_scores)
        
        # Sort highest risk entities
        for entity_type in metrics['highest_risk_entities']:
            metrics['highest_risk_entities'][entity_type].sort(
                key=lambda x: x['score'], reverse=True
            )
            metrics['highest_risk_entities'][entity_type] = \
                metrics['highest_risk_entities'][entity_type][:5]  # Top 5
        
        return metrics
