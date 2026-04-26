"""
AWS IAM Scanner Module
Handles scanning of AWS IAM users, roles, and permissions
"""

import boto3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
import logging

logger = logging.getLogger(__name__)

@dataclass
class UserPermission:
    user_name: str
    user_id: str
    arn: str
    create_date: datetime
    password_last_used: Optional[datetime]
    groups: List[str]
    attached_policies: List[Dict[str, Any]]
    inline_policies: List[Dict[str, Any]]
    roles: List[str]
    tags: Dict[str, str]

@dataclass
class RoleInfo:
    role_name: str
    role_id: str
    arn: str
    create_date: datetime
    assume_role_policy: Dict[str, Any]
    attached_policies: List[Dict[str, Any]]
    inline_policies: List[Dict[str, Any]]
    tags: Dict[str, str]

@dataclass
class PolicyInfo:
    policy_name: str
    policy_id: str
    arn: str
    create_date: datetime
    default_version_id: str
    attachment_count: int
    permissions_boundary: Optional[str]
    description: str
    policy_document: Dict[str, Any]

class IAMScanner:
    def __init__(self, aws_access_key: str = None, aws_secret_key: str = None, 
                 aws_region: str = 'us-east-1'):
        """Initialize IAM scanner with AWS credentials"""
        self.session = boto3.Session(
            aws_access_key_id=aws_access_key,
            aws_secret_access_key=aws_secret_key,
            region_name=aws_region
        )
        self.iam_client = self.session.client('iam')
        self.logger = logging.getLogger(__name__)
    
    async def scan_all_permissions(self) -> Dict[str, Any]:
        """
        Scan all IAM permissions including users, roles, and policies
        Returns comprehensive permission data
        """
        try:
            self.logger.info("Starting comprehensive IAM permissions scan")
            
            # Scan all components
            users = await self.scan_users()
            roles = await self.scan_roles()
            policies = await self.scan_policies()
            groups = await self.scan_groups()
            
            # Analyze permission relationships
            permission_matrix = self._build_permission_matrix(users, roles, policies)
            
            # Identify high-risk entities
            high_risk_entities = self._identify_high_risk_entities(users, roles, policies)
            
            # Compile results
            scan_results = {
                'scan_timestamp': datetime.utcnow().isoformat(),
                'total_users': len(users),
                'total_roles': len(roles),
                'total_policies': len(policies),
                'total_groups': len(groups),
                'users': [asdict(user) for user in users],
                'roles': [asdict(role) for role in roles],
                'policies': [asdict(policy) for policy in policies],
                'groups': groups,
                'permission_matrix': permission_matrix,
                'high_risk_entities': high_risk_entities,
                'summary': self._generate_summary(users, roles, policies)
            }
            
            self.logger.info(f"Scan completed: {len(users)} users, {len(roles)} roles, {len(policies)} policies")
            return scan_results
            
        except Exception as e:
            self.logger.error(f"Error during IAM scan: {str(e)}")
            raise
    
    async def scan_users(self) -> List[UserPermission]:
        """Scan all IAM users and their permissions"""
        users = []
        
        try:
            paginator = self.iam_client.get_paginator('list_users')
            
            for page in paginator.paginate():
                for user in page['Users']:
                    user_permission = await self._get_user_permissions(user)
                    users.append(user_permission)
            
            self.logger.info(f"Scanned {len(users)} IAM users")
            return users
            
        except Exception as e:
            self.logger.error(f"Error scanning users: {str(e)}")
            raise
    
    async def _get_user_permissions(self, user: Dict[str, Any]) -> UserPermission:
        """Get detailed permissions for a specific user"""
        user_name = user['UserName']
        
        # Get user groups
        groups = []
        try:
            group_paginator = self.iam_client.get_paginator('list_groups_for_user')
            for page in group_paginator.paginate(UserName=user_name):
                groups.extend([group['GroupName'] for group in page['Groups']])
        except Exception as e:
            self.logger.warning(f"Could not get groups for user {user_name}: {str(e)}")
        
        # Get attached managed policies
        attached_policies = []
        try:
            policy_paginator = self.iam_client.get_paginator('list_attached_user_policies')
            for page in policy_paginator.paginate(UserName=user_name):
                for policy in page['AttachedPolicies']:
                    policy_version = self.iam_client.get_policy(
                        PolicyArn=policy['PolicyArn']
                    )['Policy']
                    attached_policies.append({
                        'PolicyName': policy['PolicyName'],
                        'PolicyArn': policy['PolicyArn'],
                        'PolicyDocument': self._get_policy_document(policy['PolicyArn'])
                    })
        except Exception as e:
            self.logger.warning(f"Could not get attached policies for user {user_name}: {str(e)}")
        
        # Get inline policies
        inline_policies = []
        try:
            inline_paginator = self.iam_client.get_paginator('list_user_policies')
            for page in inline_paginator.paginate(UserName=user_name):
                for policy_name in page['PolicyNames']:
                    policy_document = self.iam_client.get_user_policy(
                        UserName=user_name,
                        PolicyName=policy_name
                    )
                    inline_policies.append({
                        'PolicyName': policy_name,
                        'PolicyDocument': policy_document['PolicyDocument']
                    })
        except Exception as e:
            self.logger.warning(f"Could not get inline policies for user {user_name}: {str(e)}")
        
        # Get user roles (if any)
        roles = []
        try:
            # This would require additional logic to check assumed roles
            # For now, we'll keep it simple
            pass
        except Exception as e:
            self.logger.warning(f"Could not get roles for user {user_name}: {str(e)}")
        
        # Get tags
        tags = {}
        try:
            tag_response = self.iam_client.list_user_tags(UserName=user_name)
            tags = {tag['Key']: tag['Value'] for tag in tag_response['Tags']}
        except Exception as e:
            self.logger.warning(f"Could not get tags for user {user_name}: {str(e)}")
        
        return UserPermission(
            user_name=user['UserName'],
            user_id=user['UserId'],
            arn=user['Arn'],
            create_date=user['CreateDate'],
            password_last_used=user.get('PasswordLastUsed'),
            groups=groups,
            attached_policies=attached_policies,
            inline_policies=inline_policies,
            roles=roles,
            tags=tags
        )
    
    async def scan_roles(self) -> List[RoleInfo]:
        """Scan all IAM roles and their permissions"""
        roles = []
        
        try:
            paginator = self.iam_client.get_paginator('list_roles')
            
            for page in paginator.paginate():
                for role in page['Roles']:
                    role_info = await self._get_role_permissions(role)
                    roles.append(role_info)
            
            self.logger.info(f"Scanned {len(roles)} IAM roles")
            return roles
            
        except Exception as e:
            self.logger.error(f"Error scanning roles: {str(e)}")
            raise
    
    async def _get_role_permissions(self, role: Dict[str, Any]) -> RoleInfo:
        """Get detailed permissions for a specific role"""
        role_name = role['RoleName']
        
        # Get attached managed policies
        attached_policies = []
        try:
            policy_paginator = self.iam_client.get_paginator('list_attached_role_policies')
            for page in policy_paginator.paginate(RoleName=role_name):
                for policy in page['AttachedPolicies']:
                    attached_policies.append({
                        'PolicyName': policy['PolicyName'],
                        'PolicyArn': policy['PolicyArn'],
                        'PolicyDocument': self._get_policy_document(policy['PolicyArn'])
                    })
        except Exception as e:
            self.logger.warning(f"Could not get attached policies for role {role_name}: {str(e)}")
        
        # Get inline policies
        inline_policies = []
        try:
            inline_paginator = self.iam_client.get_paginator('list_role_policies')
            for page in inline_paginator.paginate(RoleName=role_name):
                for policy_name in page['PolicyNames']:
                    policy_document = self.iam_client.get_role_policy(
                        RoleName=role_name,
                        PolicyName=policy_name
                    )
                    inline_policies.append({
                        'PolicyName': policy_name,
                        'PolicyDocument': policy_document['PolicyDocument']
                    })
        except Exception as e:
            self.logger.warning(f"Could not get inline policies for role {role_name}: {str(e)}")
        
        # Get tags
        tags = {}
        try:
            tag_response = self.iam_client.list_role_tags(RoleName=role_name)
            tags = {tag['Key']: tag['Value'] for tag in tag_response['Tags']}
        except Exception as e:
            self.logger.warning(f"Could not get tags for role {role_name}: {str(e)}")
        
        return RoleInfo(
            role_name=role['RoleName'],
            role_id=role['RoleId'],
            arn=role['Arn'],
            create_date=role['CreateDate'],
            assume_role_policy=role['AssumeRolePolicyDocument'],
            attached_policies=attached_policies,
            inline_policies=inline_policies,
            tags=tags
        )
    
    async def scan_policies(self) -> List[PolicyInfo]:
        """Scan all IAM managed policies"""
        policies = []
        
        try:
            paginator = self.iam_client.get_paginator('list_policies')
            
            for page in paginator.paginate(Scope='All'):
                for policy in page['Policies']:
                    policy_info = await self._get_policy_details(policy)
                    policies.append(policy_info)
            
            self.logger.info(f"Scanned {len(policies)} IAM policies")
            return policies
            
        except Exception as e:
            self.logger.error(f"Error scanning policies: {str(e)}")
            raise
    
    async def _get_policy_details(self, policy: Dict[str, Any]) -> PolicyInfo:
        """Get detailed information about a specific policy"""
        try:
            policy_version = self.iam_client.get_policy(
                PolicyArn=policy['Arn']
            )['Policy']
            
            policy_document = self._get_policy_document(policy['Arn'])
            
            return PolicyInfo(
                policy_name=policy['PolicyName'],
                policy_id=policy['PolicyId'],
                arn=policy['Arn'],
                create_date=policy['CreateDate'],
                default_version_id=policy['DefaultVersionId'],
                attachment_count=policy['AttachmentCount'],
                permissions_boundary=policy.get('PermissionsBoundary', {}).get('PermissionsBoundaryArn'),
                description=policy.get('Description', ''),
                policy_document=policy_document
            )
        except Exception as e:
            self.logger.warning(f"Could not get details for policy {policy['PolicyName']}: {str(e)}")
            return PolicyInfo(
                policy_name=policy['PolicyName'],
                policy_id=policy['PolicyId'],
                arn=policy['Arn'],
                create_date=policy['CreateDate'],
                default_version_id=policy['DefaultVersionId'],
                attachment_count=policy['AttachmentCount'],
                permissions_boundary=None,
                description=policy.get('Description', ''),
                policy_document={}
            )
    
    def _get_policy_document(self, policy_arn: str) -> Dict[str, Any]:
        """Get the policy document for a given policy ARN"""
        try:
            version_response = self.iam_client.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=self.iam_client.get_policy(PolicyArn=policy_arn)['Policy']['DefaultVersionId']
            )
            return version_response['PolicyVersion']['Document']
        except Exception as e:
            self.logger.warning(f"Could not get policy document for {policy_arn}: {str(e)}")
            return {}
    
    async def scan_groups(self) -> List[Dict[str, Any]]:
        """Scan all IAM groups"""
        groups = []
        
        try:
            paginator = self.iam_client.get_paginator('list_groups')
            
            for page in paginator.paginate():
                for group in page['Groups']:
                    group_info = {
                        'GroupName': group['GroupName'],
                        'GroupId': group['GroupId'],
                        'Arn': group['Arn'],
                        'CreateDate': group['CreateDate'],
                        'Path': group['Path']
                    }
                    groups.append(group_info)
            
            self.logger.info(f"Scanned {len(groups)} IAM groups")
            return groups
            
        except Exception as e:
            self.logger.error(f"Error scanning groups: {str(e)}")
            raise
    
    def _build_permission_matrix(self, users: List[UserPermission], 
                                roles: List[RoleInfo], 
                                policies: List[PolicyInfo]) -> Dict[str, Any]:
        """Build a matrix of permission relationships"""
        matrix = {
            'user_to_policies': {},
            'role_to_policies': {},
            'policy_to_users': {},
            'policy_to_roles': {},
            'cross_entity_permissions': []
        }
        
        # User to policies mapping
        for user in users:
            matrix['user_to_policies'][user.user_name] = {
                'attached': [p['PolicyArn'] for p in user.attached_policies],
                'inline': [p['PolicyName'] for p in user.inline_policies],
                'groups': user.groups
            }
        
        # Role to policies mapping
        for role in roles:
            matrix['role_to_policies'][role.role_name] = {
                'attached': [p['PolicyArn'] for p in role.attached_policies],
                'inline': [p['PolicyName'] for p in role.inline_policies]
            }
        
        # Reverse mappings
        for user_name, policies_dict in matrix['user_to_policies'].items():
            for policy_arn in policies_dict['attached']:
                if policy_arn not in matrix['policy_to_users']:
                    matrix['policy_to_users'][policy_arn] = []
                matrix['policy_to_users'][policy_arn].append(user_name)
        
        for role_name, policies_dict in matrix['role_to_policies'].items():
            for policy_arn in policies_dict['attached']:
                if policy_arn not in matrix['policy_to_roles']:
                    matrix['policy_to_roles'][policy_arn] = []
                matrix['policy_to_roles'][policy_arn].append(role_name)
        
        return matrix
    
    def _identify_high_risk_entities(self, users: List[UserPermission], 
                                   roles: List[RoleInfo], 
                                   policies: List[PolicyInfo]) -> Dict[str, List[str]]:
        """Identify high-risk entities based on permissions"""
        high_risk = {
            'users': [],
            'roles': [],
            'policies': []
        }
        
        # High-risk users (admin-like permissions)
        admin_keywords = ['admin', 'administrator', 'root', 'full', 'all']
        dangerous_permissions = ['*', 'Delete*', 'Terminate*', 'CreateAdmin*', 'PassRole']
        
        for user in users:
            risk_score = 0
            
            # Check for admin-like policy names
            for policy in user.attached_policies:
                if any(keyword in policy['PolicyName'].lower() for keyword in admin_keywords):
                    risk_score += 3
            
            # Check for dangerous permissions
            for policy in user.attached_policies + user.inline_policies:
                policy_doc = policy.get('PolicyDocument', {})
                for statement in policy_doc.get('Statement', []):
                    if statement.get('Effect') == 'Allow':
                        actions = statement.get('Action', [])
                        if isinstance(actions, str):
                            actions = [actions]
                        for action in actions:
                            if any(dangerous in action for dangerous in dangerous_permissions):
                                risk_score += 2
            
            # Check for unused accounts
            if user.password_last_used:
                days_unused = (datetime.utcnow() - user.password_last_used.replace(tzinfo=None)).days
                if days_unused > 90:
                    risk_score += 1
            else:
                risk_score += 2  # Never used
            
            if risk_score >= 3:
                high_risk['users'].append(user.user_name)
        
        # High-risk roles
        for role in roles:
            risk_score = 0
            
            # Check for admin-like policy names
            for policy in role.attached_policies:
                if any(keyword in policy['PolicyName'].lower() for keyword in admin_keywords):
                    risk_score += 3
            
            # Check for dangerous permissions
            for policy in role.attached_policies + role.inline_policies:
                policy_doc = policy.get('PolicyDocument', {})
                for statement in policy_doc.get('Statement', []):
                    if statement.get('Effect') == 'Allow':
                        actions = statement.get('Action', [])
                        if isinstance(actions, str):
                            actions = [actions]
                        for action in actions:
                            if any(dangerous in action for dangerous in dangerous_permissions):
                                risk_score += 2
            
            if risk_score >= 3:
                high_risk['roles'].append(role.role_name)
        
        # High-risk policies
        for policy in policies:
            risk_score = 0
            
            policy_doc = policy.policy_document
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    resources = statement.get('Resource', [])
                    
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    # Check for wildcard permissions
                    if '*' in actions or '*' in resources:
                        risk_score += 3
                    
                    # Check for dangerous actions
                    for action in actions:
                        if any(dangerous in action for dangerous in dangerous_permissions):
                            risk_score += 2
            
            if risk_score >= 3:
                high_risk['policies'].append(policy.policy_name)
        
        return high_risk
    
    def _generate_summary(self, users: List[UserPermission], 
                         roles: List[RoleInfo], 
                         policies: List[PolicyInfo]) -> Dict[str, Any]:
        """Generate summary statistics"""
        summary = {
            'total_entities': len(users) + len(roles) + len(policies),
            'users_with_mfa': 0,  # Would need additional API calls
            'unused_accounts': 0,
            'policies_with_wildcards': 0,
            'cross_account_roles': 0
        }
        
        # Count unused accounts
        for user in users:
            if user.password_last_used:
                days_unused = (datetime.utcnow() - user.password_last_used.replace(tzinfo=None)).days
                if days_unused > 90:
                    summary['unused_accounts'] += 1
            else:
                summary['unused_accounts'] += 1
        
        # Count policies with wildcards
        for policy in policies:
            policy_doc = policy.policy_document
            for statement in policy_doc.get('Statement', []):
                if statement.get('Effect') == 'Allow':
                    actions = statement.get('Action', [])
                    resources = statement.get('Resource', [])
                    
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]
                    
                    if '*' in actions or '*' in resources:
                        summary['policies_with_wildcards'] += 1
                        break
        
        return summary
