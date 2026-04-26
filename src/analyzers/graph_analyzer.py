"""
Graph Analysis Module
Analyzes permission relationships using NetworkX for graph-based insights
"""

import networkx as nx
import pandas as pd
import numpy as np
from typing import Dict, List, Any, Tuple
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)

class GraphAnalyzer:
    """Analyzes IAM permission relationships using graph theory"""
    
    def __init__(self):
        self.graph = nx.DiGraph()
        self.logger = logging.getLogger(__name__)
    
    def build_permission_graph(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Build a comprehensive permission graph from scan results
        Returns graph metrics and analysis
        """
        try:
            self.logger.info("Building permission graph")
            
            # Create graph nodes and edges
            self._create_nodes(scan_results)
            self._create_edges(scan_results)
            
            # Calculate graph metrics
            metrics = self._calculate_graph_metrics()
            
            # Identify critical nodes and paths
            critical_analysis = self._identify_critical_nodes()
            
            # Analyze permission clusters
            cluster_analysis = self._analyze_permission_clusters()
            
            # Detect permission inheritance chains
            inheritance_analysis = self._analyze_inheritance_chains()
            
            graph_analysis = {
                'graph_metrics': metrics,
                'critical_nodes': critical_analysis,
                'clusters': cluster_analysis,
                'inheritance_chains': inheritance_analysis,
                'graph_statistics': self._get_graph_statistics()
            }
            
            self.logger.info("Permission graph analysis completed")
            return graph_analysis
            
        except Exception as e:
            self.logger.error(f"Error building permission graph: {str(e)}")
            raise
    
    def _create_nodes(self, scan_results: Dict[str, Any]):
        """Create nodes for users, roles, policies, and groups"""
        
        # User nodes
        for user in scan_results.get('users', []):
            self.graph.add_node(
                user['user_name'],
                type='user',
                arn=user['arn'],
                create_date=user['create_date'],
                password_last_used=user.get('password_last_used'),
                groups=user['groups'],
                tags=user['tags']
            )
        
        # Role nodes
        for role in scan_results.get('roles', []):
            self.graph.add_node(
                role['role_name'],
                type='role',
                arn=role['arn'],
                create_date=role['create_date'],
                assume_role_policy=role['assume_role_policy'],
                tags=role['tags']
            )
        
        # Policy nodes
        for policy in scan_results.get('policies', []):
            self.graph.add_node(
                policy['policy_name'],
                type='policy',
                arn=policy['arn'],
                create_date=policy['create_date'],
                attachment_count=policy['attachment_count'],
                description=policy['description'],
                policy_document=policy['policy_document']
            )
        
        # Group nodes
        for group in scan_results.get('groups', []):
            self.graph.add_node(
                group['GroupName'],
                type='group',
                arn=group['Arn'],
                create_date=group['CreateDate'],
                path=group['Path']
            )
    
    def _create_edges(self, scan_results: Dict[str, Any]):
        """Create edges representing permission relationships"""
        
        # User to Group edges
        for user in scan_results.get('users', []):
            for group_name in user['groups']:
                if self.graph.has_node(group_name):
                    self.graph.add_edge(user['user_name'], group_name, 
                                      relationship='member_of')
        
        # User to Policy edges (attached)
        for user in scan_results.get('users', []):
            for policy in user['attached_policies']:
                policy_name = policy['PolicyName']
                if self.graph.has_node(policy_name):
                    self.graph.add_edge(user['user_name'], policy_name,
                                      relationship='attached_policy',
                                      policy_arn=policy['PolicyArn'])
        
        # User to Policy edges (inline)
        for user in scan_results.get('users', []):
            for policy in user['inline_policies']:
                policy_name = f"inline_{user['user_name']}_{policy['PolicyName']}"
                # Create inline policy node
                self.graph.add_node(
                    policy_name,
                    type='inline_policy',
                    user=user['user_name'],
                    policy_name=policy['PolicyName'],
                    policy_document=policy['PolicyDocument']
                )
                self.graph.add_edge(user['user_name'], policy_name,
                                  relationship='inline_policy')
        
        # Role to Policy edges (attached)
        for role in scan_results.get('roles', []):
            for policy in role['attached_policies']:
                policy_name = policy['PolicyName']
                if self.graph.has_node(policy_name):
                    self.graph.add_edge(role['role_name'], policy_name,
                                      relationship='attached_policy',
                                      policy_arn=policy['PolicyArn'])
        
        # Role to Policy edges (inline)
        for role in scan_results.get('roles', []):
            for policy in role['inline_policies']:
                policy_name = f"inline_{role['role_name']}_{policy['PolicyName']}"
                # Create inline policy node
                self.graph.add_node(
                    policy_name,
                    type='inline_policy',
                    role=role['role_name'],
                    policy_name=policy['PolicyName'],
                    policy_document=policy['PolicyDocument']
                )
                self.graph.add_edge(role['role_name'], policy_name,
                                  relationship='inline_policy')
        
        # Policy to Resource edges (derived from policy documents)
        for policy in scan_results.get('policies', []):
            self._add_policy_resource_edges(policy['policy_name'], 
                                          policy['policy_document'])
    
    def _add_policy_resource_edges(self, policy_name: str, policy_document: Dict[str, Any]):
        """Add edges from policies to resources based on policy document"""
        if not policy_document:
            return
        
        for statement in policy_document.get('Statement', []):
            if statement.get('Effect') == 'Allow':
                resources = statement.get('Resource', [])
                actions = statement.get('Action', [])
                
                if isinstance(resources, str):
                    resources = [resources]
                if isinstance(actions, str):
                    actions = [actions]
                
                for resource in resources:
                    # Create resource node if it doesn't exist
                    resource_id = f"resource_{resource}"
                    if not self.graph.has_node(resource_id):
                        self.graph.add_node(
                            resource_id,
                            type='resource',
                            resource_pattern=resource
                        )
                    
                    # Add edge with action information
                    self.graph.add_edge(policy_name, resource_id,
                                      relationship='allows_action',
                                      actions=actions)
    
    def _calculate_graph_metrics(self) -> Dict[str, Any]:
        """Calculate comprehensive graph metrics"""
        metrics = {}
        
        # Basic metrics
        metrics['total_nodes'] = self.graph.number_of_nodes()
        metrics['total_edges'] = self.graph.number_of_edges()
        metrics['density'] = nx.density(self.graph)
        
        # Node type distribution
        node_types = defaultdict(int)
        for node, data in self.graph.nodes(data=True):
            node_types[data.get('type', 'unknown')] += 1
        metrics['node_type_distribution'] = dict(node_types)
        
        # Edge type distribution
        edge_types = defaultdict(int)
        for u, v, data in self.graph.edges(data=True):
            edge_types[data.get('relationship', 'unknown')] += 1
        metrics['edge_type_distribution'] = dict(edge_types)
        
        # Centrality measures
        if self.graph.number_of_nodes() > 0:
            # Degree centrality
            degree_centrality = nx.degree_centrality(self.graph)
            metrics['top_nodes_by_degree'] = sorted(
                degree_centrality.items(), 
                key=lambda x: x[1], 
                reverse=True
            )[:10]
            
            # Betweenness centrality
            betweenness_centrality = nx.betweenness_centrality(self.graph)
            metrics['top_nodes_by_betweenness'] = sorted(
                betweenness_centrality.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
            
            # PageRank (for importance)
            pagerank = nx.pagerank(self.graph)
            metrics['top_nodes_by_pagerank'] = sorted(
                pagerank.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
        
        # Connectivity metrics
        if self.graph.is_directed():
            metrics['is_strongly_connected'] = nx.is_strongly_connected(self.graph)
            metrics['weakly_connected_components'] = nx.number_weakly_connected_components(self.graph)
        else:
            metrics['is_connected'] = nx.is_connected(self.graph)
            metrics['connected_components'] = nx.number_connected_components(self.graph)
        
        return metrics
    
    def _identify_critical_nodes(self) -> Dict[str, Any]:
        """Identify critical nodes in the permission graph"""
        critical_analysis = {
            'high_degree_nodes': [],
            'bridge_nodes': [],
            'central_policies': [],
            'critical_users': []
        }
        
        if self.graph.number_of_nodes() == 0:
            return critical_analysis
        
        # High degree nodes (potential single points of failure)
        degree_dict = dict(self.graph.degree())
        avg_degree = np.mean(list(degree_dict.values()))
        std_degree = np.std(list(degree_dict.values()))
        threshold = avg_degree + 2 * std_degree
        
        for node, degree in degree_dict.items():
            if degree > threshold:
                node_data = self.graph.nodes[node]
                critical_analysis['high_degree_nodes'].append({
                    'node': node,
                    'type': node_data.get('type', 'unknown'),
                    'degree': degree,
                    'risk_score': min(degree / (avg_degree + 3 * std_degree), 1.0)
                })
        
        # Bridge nodes (critical for connectivity)
        try:
            bridges = list(nx.bridges(self.graph.to_undirected()))
            for bridge in bridges:
                u, v = bridge
                u_data = self.graph.nodes[u]
                v_data = self.graph.nodes[v]
                
                critical_analysis['bridge_nodes'].append({
                    'edge': bridge,
                    'node_u': {'name': u, 'type': u_data.get('type', 'unknown')},
                    'node_v': {'name': v, 'type': v_data.get('type', 'unknown')},
                    'importance': len(list(nx.all_simple_paths(self.graph, u, v, cutoff=3)))
                })
        except:
            pass  # Bridge detection can fail on certain graph structures
        
        # Central policies (policies that connect many entities)
        for node, data in self.graph.nodes(data=True):
            if data.get('type') == 'policy':
                in_degree = self.graph.in_degree(node)
                out_degree = self.graph.out_degree(node)
                total_connections = in_degree + out_degree
                
                if total_connections > 5:  # Threshold for "central"
                    critical_analysis['central_policies'].append({
                        'policy': node,
                        'attached_entities': in_degree,
                        'resource_permissions': out_degree,
                        'centrality_score': total_connections / self.graph.number_of_nodes()
                    })
        
        # Critical users (users with many permissions or central roles)
        for node, data in self.graph.nodes(data=True):
            if data.get('type') == 'user':
                # Count direct policy connections
                policy_edges = [
                    edge for edge in self.graph.edges(node, data=True)
                    if edge[2].get('relationship') in ['attached_policy', 'inline_policy']
                ]
                
                # Count group memberships
                group_edges = [
                    edge for edge in self.graph.edges(node, data=True)
                    if edge[2].get('relationship') == 'member_of'
                ]
                
                criticality_score = len(policy_edges) * 0.7 + len(group_edges) * 0.3
                
                if criticality_score > 3:  # Threshold
                    critical_analysis['critical_users'].append({
                        'user': node,
                        'direct_policies': len(policy_edges),
                        'group_memberships': len(group_edges),
                        'criticality_score': criticality_score
                    })
        
        return critical_analysis
    
    def _analyze_permission_clusters(self) -> Dict[str, Any]:
        """Identify clusters of similar permission patterns"""
        cluster_analysis = {
            'communities': [],
            'permission_patterns': [],
            'isolated_entities': []
        }
        
        if self.graph.number_of_nodes() == 0:
            return cluster_analysis
        
        try:
            # Community detection using Louvain algorithm
            communities = nx.community.louvain_communities(self.graph)
            
            for i, community in enumerate(communities):
                if len(community) > 1:  # Ignore single-node communities
                    community_data = {
                        'community_id': i,
                        'size': len(community),
                        'nodes': list(community),
                        'node_types': self._get_community_node_types(community),
                        'density': self._calculate_community_density(community)
                    }
                    cluster_analysis['communities'].append(community_data)
            
            # Identify isolated entities (nodes with no connections)
            for node in self.graph.nodes():
                if self.graph.degree(node) == 0:
                    node_data = self.graph.nodes[node]
                    cluster_analysis['isolated_entities'].append({
                        'entity': node,
                        'type': node_data.get('type', 'unknown')
                    })
            
            # Analyze common permission patterns
            cluster_analysis['permission_patterns'] = self._identify_permission_patterns()
            
        except Exception as e:
            self.logger.warning(f"Community detection failed: {str(e)}")
        
        return cluster_analysis
    
    def _get_community_node_types(self, community: set) -> Dict[str, int]:
        """Get distribution of node types in a community"""
        type_counts = defaultdict(int)
        for node in community:
            node_type = self.graph.nodes[node].get('type', 'unknown')
            type_counts[node_type] += 1
        return dict(type_counts)
    
    def _calculate_community_density(self, community: set) -> float:
        """Calculate density of a community subgraph"""
        subgraph = self.graph.subgraph(community)
        return nx.density(subgraph)
    
    def _identify_permission_patterns(self) -> List[Dict[str, Any]]:
        """Identify common permission patterns in the graph"""
        patterns = []
        
        # Pattern 1: Users with identical policy sets
        user_policy_map = defaultdict(list)
        for node, data in self.graph.nodes(data=True):
            if data.get('type') == 'user':
                policies = [
                    neighbor for neighbor in self.graph.neighbors(node)
                    if self.graph.nodes[neighbor].get('type') in ['policy', 'inline_policy']
                ]
                policy_signature = tuple(sorted(policies))
                user_policy_map[policy_signature].append(node)
        
        for policy_set, users in user_policy_map.items():
            if len(users) > 1:  # Pattern found
                patterns.append({
                    'pattern_type': 'identical_user_policies',
                    'entities': users,
                    'policy_count': len(policy_set),
                    'risk_level': 'medium' if len(policy_set) > 5 else 'low'
                })
        
        # Pattern 2: Policies attached to many entities
        for node, data in self.graph.nodes(data=True):
            if data.get('type') == 'policy':
                attached_entities = list(self.graph.predecessors(node))
                if len(attached_entities) > 10:  # Threshold
                    patterns.append({
                        'pattern_type': 'widely_attached_policy',
                        'policy': node,
                        'attachment_count': len(attached_entities),
                        'risk_level': 'high'
                    })
        
        return patterns
    
    def _analyze_inheritance_chains(self) -> Dict[str, Any]:
        """Analyze permission inheritance chains"""
        inheritance_analysis = {
            'group_inheritance_chains': [],
            'role_assumption_chains': [],
            'policy_inheritance_depth': {},
            'circular_dependencies': []
        }
        
        # Group inheritance chains
        group_nodes = [
            node for node, data in self.graph.nodes(data=True)
            if data.get('type') == 'group'
        ]
        
        for group in group_nodes:
            # Find users in this group
            users_in_group = [
                node for node in self.graph.predecessors(group)
                if self.graph.nodes[node].get('type') == 'user'
            ]
            
            # Find policies attached to users in this group
            group_policies = set()
            for user in users_in_group:
                user_policies = [
                    neighbor for neighbor in self.graph.neighbors(user)
                    if self.graph.nodes[neighbor].get('type') in ['policy', 'inline_policy']
                ]
                group_policies.update(user_policies)
            
            if len(users_in_group) > 0 and len(group_policies) > 0:
                inheritance_analysis['group_inheritance_chains'].append({
                    'group': group,
                    'member_count': len(users_in_group),
                    'inherited_policies': len(group_policies),
                    'users': users_in_group
                })
        
        # Role assumption chains
        role_nodes = [
            node for node, data in self.graph.nodes(data=True)
            if data.get('type') == 'role'
        ]
        
        for role in role_nodes:
            # This would require additional AWS API calls to get role assumption data
            # For now, we'll track role-to-policy relationships
            role_policies = [
                neighbor for neighbor in self.graph.neighbors(role)
                if self.graph.nodes[neighbor].get('type') in ['policy', 'inline_policy']
            ]
            
            if len(role_policies) > 0:
                inheritance_analysis['role_assumption_chains'].append({
                    'role': role,
                    'policy_count': len(role_policies),
                    'policies': role_policies
                })
        
        # Policy inheritance depth
        for node, data in self.graph.nodes(data=True):
            if data.get('type') in ['user', 'role']:
                depth = len(list(nx.single_source_shortest_path_length(
                    self.graph, node, cutoff=3
                )))
                inheritance_analysis['policy_inheritance_depth'][node] = depth
        
        # Detect circular dependencies
        try:
            cycles = list(nx.simple_cycles(self.graph))
            for cycle in cycles:
                if len(cycle) > 2:  # Ignore trivial cycles
                    inheritance_analysis['circular_dependencies'].append({
                        'cycle': cycle,
                        'length': len(cycle),
                        'risk_level': 'high'
                    })
        except:
            pass  # Cycle detection can be expensive for large graphs
        
        return inheritance_analysis
    
    def _get_graph_statistics(self) -> Dict[str, Any]:
        """Get additional graph statistics"""
        stats = {}
        
        if self.graph.number_of_nodes() > 0:
            # Degree distribution
            degrees = [d for n, d in self.graph.degree()]
            stats['degree_stats'] = {
                'mean': np.mean(degrees),
                'median': np.median(degrees),
                'std': np.std(degrees),
                'min': min(degrees),
                'max': max(degrees)
            }
            
            # Path analysis
            if nx.is_weakly_connected(self.graph):
                try:
                    avg_path_length = nx.average_shortest_path_length(self.graph)
                    stats['average_path_length'] = avg_path_length
                except:
                    stats['average_path_length'] = None
            
            # Clustering coefficient
            try:
                clustering_coeff = nx.average_clustering(self.graph.to_undirected())
                stats['clustering_coefficient'] = clustering_coeff
            except:
                stats['clustering_coefficient'] = None
        
        return stats
    
    def get_permission_path(self, source: str, target: str) -> List[str]:
        """Find permission path between two entities"""
        try:
            if self.graph.has_node(source) and self.graph.has_node(target):
                path = nx.shortest_path(self.graph, source, target)
                return path
            else:
                return []
        except nx.NetworkXNoPath:
            return []
    
    def get_entity_permissions(self, entity: str) -> Dict[str, Any]:
        """Get all permissions for a specific entity"""
        if not self.graph.has_node(entity):
            return {}
        
        entity_data = self.graph.nodes[entity]
        permissions = {
            'entity': entity,
            'type': entity_data.get('type', 'unknown'),
            'direct_policies': [],
            'inherited_policies': [],
            'effective_permissions': []
        }
        
        # Direct policies
        for neighbor in self.graph.neighbors(entity):
            neighbor_data = self.graph.nodes[neighbor]
            if neighbor_data.get('type') in ['policy', 'inline_policy']:
                edge_data = self.graph.get_edge_data(entity, neighbor)
                permissions['direct_policies'].append({
                    'policy': neighbor,
                    'relationship': edge_data.get('relationship', 'unknown'),
                    'policy_document': neighbor_data.get('policy_document', {})
                })
        
        # Inherited policies (through groups)
        if entity_data.get('type') == 'user':
            for neighbor in self.graph.neighbors(entity):
                neighbor_data = self.graph.nodes[neighbor]
                if neighbor_data.get('type') == 'group':
                    # Get policies attached to the group
                    for group_neighbor in self.graph.neighbors(neighbor):
                        group_neighbor_data = self.graph.nodes[group_neighbor]
                        if group_neighbor_data.get('type') in ['policy', 'inline_policy']:
                            permissions['inherited_policies'].append({
                                'policy': group_neighbor,
                                'through_group': neighbor,
                                'policy_document': group_neighbor_data.get('policy_document', {})
                            })
        
        return permissions
