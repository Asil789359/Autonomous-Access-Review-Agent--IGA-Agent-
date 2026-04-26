"""
Anomaly Detection Module
Detects unusual permission patterns and over-privileged access using ML techniques
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import silhouette_score
from typing import Dict, List, Any, Tuple
import logging
from collections import defaultdict, Counter
import json

logger = logging.getLogger(__name__)

class AnomalyDetector:
    """Detects anomalies in IAM permission patterns"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            'isolation_forest_contamination': 0.1,
            'min_cluster_size': 3,
            'permission_similarity_threshold': 0.8
        }
        self.logger = logging.getLogger(__name__)
    
    def detect_anomalies(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive anomaly detection on IAM scan results
        Returns detailed anomaly analysis
        """
        try:
            self.logger.info("Starting anomaly detection")
            
            # Prepare feature data
            feature_matrix, entity_mapping = self._prepare_feature_matrix(scan_results)
            
            if feature_matrix.empty:
                self.logger.warning("No data available for anomaly detection")
                return {'anomalies': [], 'outliers': [], 'clusters': []}
            
            # Detect outliers using Isolation Forest
            outliers = self._detect_outliers(feature_matrix, entity_mapping)
            
            # Detect permission clusters
            clusters = self._detect_permission_clusters(feature_matrix, entity_mapping)
            
            # Detect permission anomalies
            permission_anomalies = self._detect_permission_anomalies(scan_results)
            
            # Detect usage anomalies
            usage_anomalies = self._detect_usage_anomalies(scan_results)
            
            # Detect temporal anomalies
            temporal_anomalies = self._detect_temporal_anomalies(scan_results)
            
            # Compile anomaly analysis
            anomaly_analysis = {
                'detection_timestamp': pd.Timestamp.now().isoformat(),
                'outliers': outliers,
                'clusters': clusters,
                'permission_anomalies': permission_anomalies,
                'usage_anomalies': usage_anomalies,
                'temporal_anomalies': temporal_anomalies,
                'anomaly_summary': self._generate_anomaly_summary(
                    outliers, permission_anomalies, usage_anomalies, temporal_anomalies
                ),
                'risk_assessment': self._assess_anomaly_risks(
                    outliers, permission_anomalies, usage_anomalies
                )
            }
            
            self.logger.info(f"Anomaly detection completed. Found {len(outliers)} outliers")
            return anomaly_analysis
            
        except Exception as e:
            self.logger.error(f"Error during anomaly detection: {str(e)}")
            raise
    
    def _prepare_feature_matrix(self, scan_results: Dict[str, Any]) -> Tuple[pd.DataFrame, Dict[str, str]]:
        """Prepare feature matrix for ML algorithms"""
        features = []
        entity_mapping = {}
        
        # Process users
        for i, user in enumerate(scan_results.get('users', [])):
            entity_mapping[i] = f"user_{user['user_name']}"
            
            # User features
            user_features = {
                'entity_type': 0,  # user
                'attached_policies_count': len(user['attached_policies']),
                'inline_policies_count': len(user['inline_policies']),
                'groups_count': len(user['groups']),
                'total_policies': len(user['attached_policies']) + len(user['inline_policies']),
                'has_admin_policies': self._has_admin_policies(user['attached_policies'] + user['inline_policies']),
                'policy_diversity': self._calculate_policy_diversity(user['attached_policies'] + user['inline_policies']),
                'account_age_days': self._calculate_account_age(user['create_date']),
                'days_since_last_use': self._calculate_days_since_last_use(user.get('password_last_used')),
                'has_wildcard_permissions': self._has_wildcard_permissions(user['attached_policies'] + user['inline_policies']),
                'permission_complexity': self._calculate_permission_complexity(user['attached_policies'] + user['inline_policies'])
            }
            features.append(user_features)
        
        # Process roles
        current_index = len(features)
        for i, role in enumerate(scan_results.get('roles', [])):
            entity_mapping[current_index + i] = f"role_{role['role_name']}"
            
            # Role features
            role_features = {
                'entity_type': 1,  # role
                'attached_policies_count': len(role['attached_policies']),
                'inline_policies_count': len(role['inline_policies']),
                'groups_count': 0,  # roles don't belong to groups
                'total_policies': len(role['attached_policies']) + len(role['inline_policies']),
                'has_admin_policies': self._has_admin_policies(role['attached_policies'] + role['inline_policies']),
                'policy_diversity': self._calculate_policy_diversity(role['attached_policies'] + role['inline_policies']),
                'account_age_days': self._calculate_account_age(role['create_date']),
                'days_since_last_use': -1,  # roles don't have last used
                'has_wildcard_permissions': self._has_wildcard_permissions(role['attached_policies'] + role['inline_policies']),
                'permission_complexity': self._calculate_permission_complexity(role['attached_policies'] + role['inline_policies'])
            }
            features.append(role_features)
        
        # Process policies
        current_index = len(features)
        for i, policy in enumerate(scan_results.get('policies', [])):
            entity_mapping[current_index + i] = f"policy_{policy['policy_name']}"
            
            # Policy features
            policy_features = {
                'entity_type': 2,  # policy
                'attached_policies_count': 0,  # policies don't have attached policies
                'inline_policies_count': 0,
                'groups_count': 0,
                'total_policies': 0,
                'has_admin_policies': self._policy_is_admin(policy['policy_document']),
                'policy_diversity': self._calculate_policy_document_diversity(policy['policy_document']),
                'account_age_days': self._calculate_account_age(policy['create_date']),
                'days_since_last_use': -1,
                'has_wildcard_permissions': self._policy_has_wildcards(policy['policy_document']),
                'permission_complexity': self._calculate_policy_document_complexity(policy['policy_document']),
                'attachment_count': policy['attachment_count']
            }
            features.append(policy_features)
        
        feature_df = pd.DataFrame(features)
        
        # Handle missing values
        feature_df = feature_df.fillna(0)
        
        return feature_df, entity_mapping
    
    def _has_admin_policies(self, policies: List[Dict[str, Any]]) -> int:
        """Check if entity has admin-like policies"""
        admin_keywords = ['admin', 'administrator', 'root', 'full', 'all', 'poweruser']
        
        for policy in policies:
            policy_name = policy.get('PolicyName', '').lower()
            if any(keyword in policy_name for keyword in admin_keywords):
                return 1
            
            # Check policy document for admin permissions
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    # Check for admin-like actions
                    for action in actions:
                        if '*' in action or 'Admin' in action or 'Full' in action:
                            return 1
        
        return 0
    
    def _calculate_policy_diversity(self, policies: List[Dict[str, Any]]) -> float:
        """Calculate diversity of policy types"""
        if not policies:
            return 0.0
        
        policy_types = set()
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    
                    for action in actions:
                        # Extract service type (e.g., 's3' from 's3:GetObject')
                        if ':' in action:
                            service = action.split(':')[0]
                            policy_types.add(service)
                        else:
                            policy_types.add(action)
        
        return len(policy_types) / len(policies) if policies else 0.0
    
    def _calculate_account_age(self, create_date) -> int:
        """Calculate account age in days"""
        try:
            if isinstance(create_date, str):
                create_date = pd.to_datetime(create_date)
            return (pd.Timestamp.now() - create_date).days
        except:
            return 0
    
    def _calculate_days_since_last_use(self, last_used) -> int:
        """Calculate days since last use"""
        try:
            if last_used is None:
                return 9999  # Never used
            if isinstance(last_used, str):
                last_used = pd.to_datetime(last_used)
            return (pd.Timestamp.now() - last_used).days
        except:
            return 9999
    
    def _has_wildcard_permissions(self, policies: List[Dict[str, Any]]) -> int:
        """Check if entity has wildcard permissions"""
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    resources = statement.get('Resource', [])
                    
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    # Check for wildcards
                    if '*' in actions or '*' in resources:
                        return 1
        
        return 0
    
    def _calculate_permission_complexity(self, policies: List[Dict[str, Any]]) -> int:
        """Calculate permission complexity score"""
        complexity = 0
        
        for policy in policies:
            policy_doc = policy.get('PolicyDocument', {})
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    resources = statement.get('Resource', [])
                    conditions = statement.get('Condition', {})
                    
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    complexity += len(actions) + len(resources) + len(conditions)
        
        return complexity
    
    def _policy_is_admin(self, policy_document: Dict[str, Any]) -> int:
        """Check if policy document contains admin permissions"""
        admin_keywords = ['admin', 'administrator', 'root', 'full', 'all']
        
        for statement in policy_document.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]
                
                for action in actions:
                    if any(keyword in action.lower() for keyword in admin_keywords):
                        return 1
                    if '*' in action:
                        return 1
        
        return 0
    
    def _calculate_policy_document_diversity(self, policy_document: Dict[str, Any]) -> float:
        """Calculate diversity of services in policy document"""
        services = set()
        
        for statement in policy_document.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]
                
                for action in actions:
                    if ':' in action:
                        service = action.split(':')[0]
                        services.add(service)
        
        return len(services)
    
    def _policy_has_wildcards(self, policy_document: Dict[str, Any]) -> int:
        """Check if policy document has wildcards"""
        for statement in policy_document.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                resources = statement.get('Resource', [])
                
                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]
                
                if '*' in actions or '*' in resources:
                    return 1
        
        return 0
    
    def _calculate_policy_document_complexity(self, policy_document: Dict[str, Any]) -> int:
        """Calculate complexity of policy document"""
        complexity = 0
        
        for statement in policy_document.get('Statement', []):
            actions = statement.get('Action', [])
            resources = statement.get('Resource', [])
            conditions = statement.get('Condition', {})
            
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            
            complexity += len(actions) + len(resources) + len(conditions)
        
        return complexity
    
    def _detect_outliers(self, feature_matrix: pd.DataFrame, entity_mapping: Dict[str, str]) -> List[Dict[str, Any]]:
        """Detect outliers using Isolation Forest"""
        outliers = []
        
        try:
            # Standardize features
            scaler = StandardScaler()
            scaled_features = scaler.fit_transform(feature_matrix)
            
            # Apply Isolation Forest
            iso_forest = IsolationForest(
                contamination=self.config['isolation_forest_contamination'],
                random_state=42
            )
            outlier_labels = iso_forest.fit_predict(scaled_features)
            
            # Get outlier scores
            outlier_scores = iso_forest.decision_function(scaled_features)
            
            # Identify outliers
            for i, (label, score) in enumerate(zip(outlier_labels, outlier_scores)):
                if label == -1:  # Outlier
                    entity_name = entity_mapping.get(i, f"entity_{i}")
                    
                    # Get feature values for this entity
                    entity_features = feature_matrix.iloc[i].to_dict()
                    
                    outliers.append({
                        'entity': entity_name,
                        'outlier_score': float(score),
                        'risk_level': 'high' if score < -0.5 else 'medium',
                        'features': entity_features,
                        'anomaly_type': 'statistical_outlier',
                        'description': self._generate_outlier_description(entity_features)
                    })
            
            # Sort by outlier score (most anomalous first)
            outliers.sort(key=lambda x: x['outlier_score'])
            
        except Exception as e:
            self.logger.error(f"Error in outlier detection: {str(e)}")
        
        return outliers
    
    def _detect_permission_clusters(self, feature_matrix: pd.DataFrame, entity_mapping: Dict[str, str]) -> List[Dict[str, Any]]:
        """Detect permission clusters using DBSCAN"""
        clusters = []
        
        try:
            # Standardize features
            scaler = StandardScaler()
            scaled_features = scaler.fit_transform(feature_matrix)
            
            # Apply DBSCAN
            dbscan = DBSCAN(eps=0.5, min_samples=self.config['min_cluster_size'])
            cluster_labels = dbscan.fit_predict(scaled_features)
            
            # Group entities by cluster
            cluster_groups = defaultdict(list)
            for i, label in enumerate(cluster_labels):
                cluster_groups[label].append(entity_mapping.get(i, f"entity_{i}"))
            
            # Analyze each cluster
            for cluster_id, entities in cluster_groups.items():
                if cluster_id != -1 and len(entities) >= self.config['min_cluster_size']:  # Not noise
                    # Calculate cluster characteristics
                    cluster_indices = [i for i, entity in enumerate(entity_mapping.values()) if entity in entities]
                    cluster_features = feature_matrix.iloc[cluster_indices]
                    
                    cluster_info = {
                        'cluster_id': int(cluster_id),
                        'size': len(entities),
                        'entities': entities,
                        'entity_types': self._get_cluster_entity_types(entities),
                        'characteristics': {
                            'mean_policies': float(cluster_features['total_policies'].mean()),
                            'mean_complexity': float(cluster_features['permission_complexity'].mean()),
                            'admin_percentage': float(cluster_features['has_admin_policies'].mean()),
                            'wildcard_percentage': float(cluster_features['has_wildcard_permissions'].mean())
                        },
                        'risk_level': self._assess_cluster_risk(cluster_features)
                    }
                    clusters.append(cluster_info)
            
        except Exception as e:
            self.logger.error(f"Error in cluster detection: {str(e)}")
        
        return clusters
    
    def _get_cluster_entity_types(self, entities: List[str]) -> Dict[str, int]:
        """Get distribution of entity types in cluster"""
        type_counts = defaultdict(int)
        for entity in entities:
            if entity.startswith('user_'):
                type_counts['user'] += 1
            elif entity.startswith('role_'):
                type_counts['role'] += 1
            elif entity.startswith('policy_'):
                type_counts['policy'] += 1
        return dict(type_counts)
    
    def _assess_cluster_risk(self, cluster_features: pd.DataFrame) -> str:
        """Assess risk level of a cluster"""
        admin_percentage = cluster_features['has_admin_policies'].mean()
        wildcard_percentage = cluster_features['has_wildcard_permissions'].mean()
        mean_complexity = cluster_features['permission_complexity'].mean()
        
        risk_score = (admin_percentage * 0.4 + 
                     wildcard_percentage * 0.4 + 
                     min(mean_complexity / 20, 1.0) * 0.2)
        
        if risk_score >= 0.7:
            return 'high'
        elif risk_score >= 0.4:
            return 'medium'
        else:
            return 'low'
    
    def _generate_outlier_description(self, features: Dict[str, Any]) -> str:
        """Generate description of why an entity is an outlier"""
        descriptions = []
        
        if features['total_policies'] > 10:
            descriptions.append(f"unusually high policy count ({features['total_policies']})")
        
        if features['has_admin_policies']:
            descriptions.append("has administrative permissions")
        
        if features['has_wildcard_permissions']:
            descriptions.append("has wildcard permissions")
        
        if features['permission_complexity'] > 20:
            descriptions.append(f"high permission complexity ({features['permission_complexity']})")
        
        if features['days_since_last_use'] > 180:
            descriptions.append(f"unused for {features['days_since_last_use']} days")
        
        if features['policy_diversity'] > 5:
            descriptions.append(f"high policy diversity ({features['policy_diversity']:.1f})")
        
        return "; ".join(descriptions) if descriptions else "unusual permission pattern"
    
    def _detect_permission_anomalies(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect specific permission anomalies"""
        anomalies = []
        
        # Anomaly 1: Users with no policies but in groups
        for user in scan_results.get('users', []):
            total_policies = len(user['attached_policies']) + len(user['inline_policies'])
            if total_policies == 0 and len(user['groups']) > 0:
                anomalies.append({
                    'type': 'user_no_direct_policies',
                    'entity': user['user_name'],
                    'description': f"User {user['user_name']} has no direct policies but is in {len(user['groups'])} groups",
                    'risk_level': 'medium'
                })
        
        # Anomaly 2: Roles with no policies
        for role in scan_results.get('roles', []):
            total_policies = len(role['attached_policies']) + len(role['inline_policies'])
            if total_policies == 0:
                anomalies.append({
                    'type': 'role_no_policies',
                    'entity': role['role_name'],
                    'description': f"Role {role['role_name']} has no policies attached",
                    'risk_level': 'low'
                })
        
        # Anomaly 3: Policies with no attachments
        for policy in scan_results.get('policies', []):
            if policy['attachment_count'] == 0:
                anomalies.append({
                    'type': 'policy_unused',
                    'entity': policy['policy_name'],
                    'description': f"Policy {policy['policy_name']} is not attached to any entity",
                    'risk_level': 'low'
                })
        
        # Anomaly 4: Users with excessive policies
        for user in scan_results.get('users', []):
            total_policies = len(user['attached_policies']) + len(user['inline_policies'])
            if total_policies > 15:
                anomalies.append({
                    'type': 'user_excessive_policies',
                    'entity': user['user_name'],
                    'description': f"User {user['user_name']} has {total_policies} policies (threshold: 15)",
                    'risk_level': 'high'
                })
        
        return anomalies
    
    def _detect_usage_anomalies(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect usage-based anomalies"""
        anomalies = []
        
        # Anomaly 1: Unused accounts
        for user in scan_results.get('users', []):
            last_used = user.get('password_last_used')
            if last_used is None:
                anomalies.append({
                    'type': 'unused_account',
                    'entity': user['user_name'],
                    'description': f"User {user['user_name']} has never used their account",
                    'risk_level': 'high'
                })
            else:
                try:
                    days_since_use = (pd.Timestamp.now() - pd.to_datetime(last_used)).days
                    if days_since_use > 90:
                        anomalies.append({
                            'type': 'dormant_account',
                            'entity': user['user_name'],
                            'description': f"User {user['user_name']} hasn't used account for {days_since_use} days",
                            'risk_level': 'medium'
                        })
                except:
                    pass
        
        return anomalies
    
    def _detect_temporal_anomalies(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect temporal anomalies"""
        anomalies = []
        
        # Anomaly 1: Recently created accounts with high privileges
        for user in scan_results.get('users', []):
            try:
                account_age = (pd.Timestamp.now() - pd.to_datetime(user['create_date'])).days
                total_policies = len(user['attached_policies']) + len(user['inline_policies'])
                
                if account_age < 7 and total_policies > 5:
                    anomalies.append({
                        'type': 'new_account_high_privileges',
                        'entity': user['user_name'],
                        'description': f"New user {user['user_name']} ({account_age} days old) has {total_policies} policies",
                        'risk_level': 'high'
                    })
            except:
                pass
        
        return anomalies
    
    def _generate_anomaly_summary(self, outliers: List[Dict], permission_anomalies: List[Dict], 
                                usage_anomalies: List[Dict], temporal_anomalies: List[Dict]) -> Dict[str, Any]:
        """Generate summary of all anomalies"""
        summary = {
            'total_anomalies': len(outliers) + len(permission_anomalies) + len(usage_anomalies) + len(temporal_anomalies),
            'by_type': {
                'statistical_outliers': len(outliers),
                'permission_anomalies': len(permission_anomalies),
                'usage_anomalies': len(usage_anomalies),
                'temporal_anomalies': len(temporal_anomalies)
            },
            'by_risk_level': {
                'high': 0,
                'medium': 0,
                'low': 0
            },
            'most_anomalous_entities': []
        }
        
        # Count by risk level
        all_anomalies = outliers + permission_anomalies + usage_anomalies + temporal_anomalies
        for anomaly in all_anomalies:
            risk_level = anomaly.get('risk_level', 'low')
            summary['by_risk_level'][risk_level] += 1
        
        # Get most anomalous entities
        entity_counts = Counter()
        for anomaly in all_anomalies:
            entity = anomaly.get('entity', 'unknown')
            entity_counts[entity] += 1
        
        summary['most_anomalous_entities'] = [
            {'entity': entity, 'anomaly_count': count}
            for entity, count in entity_counts.most_common(10)
        ]
        
        return summary
    
    def _assess_anomaly_risks(self, outliers: List[Dict], permission_anomalies: List[Dict], 
                            usage_anomalies: List[Dict]) -> Dict[str, Any]:
        """Assess overall risk from anomalies"""
        risk_assessment = {
            'overall_risk_score': 0.0,
            'risk_factors': [],
            'recommendations': []
        }
        
        # Calculate risk score
        high_risk_count = (
            sum(1 for o in outliers if o.get('risk_level') == 'high') +
            sum(1 for p in permission_anomalies if p.get('risk_level') == 'high') +
            sum(1 for u in usage_anomalies if u.get('risk_level') == 'high')
        )
        
        medium_risk_count = (
            sum(1 for o in outliers if o.get('risk_level') == 'medium') +
            sum(1 for p in permission_anomalies if p.get('risk_level') == 'medium') +
            sum(1 for u in usage_anomalies if u.get('risk_level') == 'medium')
        )
        
        total_anomalies = len(outliers) + len(permission_anomalies) + len(usage_anomalies)
        
        if total_anomalies > 0:
            risk_assessment['overall_risk_score'] = (high_risk_count * 1.0 + medium_risk_count * 0.5) / total_anomalies
        
        # Risk factors
        if high_risk_count > 0:
            risk_assessment['risk_factors'].append(f"{high_risk_count} high-risk anomalies detected")
        
        if len(outliers) > total_anomalies * 0.2:
            risk_assessment['risk_factors'].append("High number of statistical outliers")
        
        if len(usage_anomalies) > 0:
            risk_assessment['risk_factors'].append(f"{len(usage_anomalies)} usage-related anomalies")
        
        # Recommendations
        if high_risk_count > 0:
            risk_assessment['recommendations'].append("Immediately review high-risk anomalies")
        
        if len(usage_anomalies) > 0:
            risk_assessment['recommendations'].append("Review and disable unused accounts")
        
        if len(outliers) > 0:
            risk_assessment['recommendations'].append("Investigate statistical outliers for potential security issues")
        
        return risk_assessment
