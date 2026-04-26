"""
Web Dashboard Application
Interactive dashboard for visualizing IAM permission analysis
"""

import dash
from dash import dcc, html, Input, Output, callback
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import json
from datetime import datetime
import os
from typing import Dict, Any

from ..core.iga_agent import IGAAgent

def create_dashboard_app() -> dash.Dash:
    """Create and configure the Dash dashboard application"""
    
    app = dash.Dash(__name__, external_stylesheets=['https://codepen.io/chriddyp/pen/bWLwgP.css'])
    app.title = "IGA Agent Dashboard"
    
    # Load sample data or recent analysis
    sample_data = load_sample_data()
    
    app.layout = create_layout(sample_data)
    
    # Register callbacks
    register_callbacks(app, sample_data)
    
    return app

def load_sample_data() -> Dict[str, Any]:
    """Load sample or recent analysis data"""
    try:
        # Try to load recent analysis results
        data_dir = "data"
        if os.path.exists(f"{data_dir}/risk_assessment.json"):
            with open(f"{data_dir}/risk_assessment.json", 'r') as f:
                return json.load(f)
    except:
        pass
    
    # Return sample data if no real data available
    return generate_sample_data()

def generate_sample_data() -> Dict[str, Any]:
    """Generate sample data for demonstration"""
    return {
        'risk_scores': {
            'users': {
                'admin-user': {'overall_score': 0.85, 'risk_level': 'critical'},
                'dev-user': {'overall_score': 0.45, 'risk_level': 'medium'},
                'analyst-user': {'overall_score': 0.25, 'risk_level': 'low'}
            },
            'roles': {
                'admin-role': {'overall_score': 0.9, 'risk_level': 'critical'},
                'dev-role': {'overall_score': 0.5, 'risk_level': 'medium'},
                'readonly-role': {'overall_score': 0.1, 'risk_level': 'low'}
            },
            'policies': {
                'admin-policy': {'overall_score': 0.8, 'risk_level': 'high'},
                'dev-policy': {'overall_score': 0.4, 'risk_level': 'medium'},
                'readonly-policy': {'overall_score': 0.2, 'risk_level': 'low'}
            }
        },
        'anomalies': {
            'outliers': [
                {'entity': 'admin-user', 'risk_level': 'high', 'description': 'Unusual permission pattern'}
            ],
            'anomaly_summary': {
                'total_anomalies': 5,
                'by_risk_level': {'high': 2, 'medium': 2, 'low': 1}
            }
        },
        'llm_insights': {
            'security_insights': {
                'critical_issues': [
                    {'issue': 'Wildcard permissions detected', 'severity': 'high'}
                ]
            }
        }
    }

def create_layout(data: Dict[str, Any]) -> html.Div:
    """Create the dashboard layout"""
    
    return html.Div([
        # Header
        html.Header([
            html.H1("Autonomous Access Review Agent Dashboard", 
                   className="dashboard-title"),
            html.P("Real-time IAM Permission Analysis and Risk Assessment",
                   className="dashboard-subtitle")
        ], className="dashboard-header"),
        
        # Main content
        html.Div([
            # Summary cards
            create_summary_cards(data),
            
            # Charts section
            html.Div([
                # Risk distribution chart
                html.Div([
                    dcc.Graph(
                        id='risk-distribution-chart',
                        figure=create_risk_distribution_chart(data)
                    )
                ], className="chart-container"),
                
                # Risk heatmap
                html.Div([
                    dcc.Graph(
                        id='risk-heatmap-chart',
                        figure=create_risk_heatmap(data)
                    )
                ], className="chart-container"),
                
            ], className="charts-row"),
            
            # Detailed analysis tabs
            create_analysis_tabs(data),
            
            # Anomalies section
            create_anomalies_section(data),
            
            # Recommendations section
            create_recommendations_section(data),
            
        ], className="dashboard-content"),
        
        # Footer
        html.Footer([
            html.P(f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"),
            html.P("IGA Agent - Autonomous Access Review")
        ], className="dashboard-footer"),
        
        # Store data for callbacks
        dcc.Store(id='stored-data', data=data)
    ])

def create_summary_cards(data: Dict[str, Any]) -> html.Div:
    """Create summary cards section"""
    
    risk_scores = data.get('risk_scores', {})
    anomalies = data.get('anomalies', {})
    
    # Calculate metrics
    total_entities = sum(len(entities) for entities in risk_scores.values())
    high_risk_count = sum(
        1 for entities in risk_scores.values()
        for entity_data in entities.values()
        if entity_data.get('risk_level') in ['high', 'critical']
    )
    total_anomalies = anomalies.get('anomaly_summary', {}).get('total_anomalies', 0)
    
    return html.Div([
        html.Div([
            html.H3(str(total_entities), className="metric-value"),
            html.P("Total Entities", className="metric-label")
        ], className="summary-card"),
        
        html.Div([
            html.H3(str(high_risk_count), className="metric-value risk-high"),
            html.P("High Risk Entities", className="metric-label")
        ], className="summary-card"),
        
        html.Div([
            html.H3(str(total_anomalies), className="metric-value risk-medium"),
            html.P("Anomalies Detected", className="metric-label")
        ], className="summary-card"),
        
        html.Div([
            html.H3("85%", className="metric-value risk-low"),
            html.P("Compliance Score", className="metric-label")
        ], className="summary-card"),
    ], className="summary-cards")

def create_risk_distribution_chart(data: Dict[str, Any]) -> go.Figure:
    """Create risk distribution pie chart"""
    
    risk_scores = data.get('risk_scores', {})
    risk_distribution = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
    
    for entities in risk_scores.values():
        for entity_data in entities.values():
            risk_level = entity_data.get('risk_level', 'low')
            risk_distribution[risk_level] += 1
    
    labels = list(risk_distribution.keys())
    values = list(risk_distribution.values())
    colors = ['#28a745', '#ffc107', '#fd7e14', '#dc3545']
    
    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.4,
        marker_colors=colors,
        textinfo='label+percent',
        textposition='outside'
    )])
    
    fig.update_layout(
        title="Risk Distribution",
        font=dict(size=14),
        showlegend=True,
        height=400
    )
    
    return fig

def create_risk_heatmap(data: Dict[str, Any]) -> go.Figure:
    """Create risk heatmap"""
    
    risk_scores = data.get('risk_scores', {})
    heatmap_data = []
    
    for entity_type, entities in risk_scores.items():
        for entity_name, entity_data in entities.items():
            heatmap_data.append({
                'Entity': entity_name,
                'Type': entity_type.capitalize(),
                'Risk Score': entity_data.get('overall_score', 0),
                'Risk Level': entity_data.get('risk_level', 'low')
            })
    
    if not heatmap_data:
        # Create empty chart if no data
        fig = go.Figure()
        fig.update_layout(
            title="Risk Heatmap - No Data Available",
            xaxis=dict(title="Entities"),
            yaxis=dict(title="Types"),
            height=400
        )
        return fig
    
    df = pd.DataFrame(heatmap_data)
    
    # Create color map
    color_map = {'low': '#28a745', 'medium': '#ffc107', 'high': '#fd7e14', 'critical': '#dc3545'}
    colors = [color_map[level] for level in df['Risk Level']]
    
    fig = go.Figure(data=go.Heatmap(
        z=df['Risk Score'].values.reshape(-1, 1),
        x=df['Entity'].values,
        y=df['Type'].values,
        colorscale='RdYlGn_r',
        showscale=True,
        text=df['Risk Score'].values,
        texttemplate="%{text:.2f}",
        textfont={"size": 10}
    ))
    
    fig.update_layout(
        title="Risk Heatmap by Entity",
        xaxis=dict(title="Entities"),
        yaxis=dict(title="Types"),
        height=400
    )
    
    return fig

def create_analysis_tabs(data: Dict[str, Any]) -> html.Div:
    """Create analysis tabs section"""
    
    return html.Div([
        dcc.Tabs(id="analysis-tabs", value="risk-scores", children=[
            dcc.Tab(label="Risk Scores", value="risk-scores"),
            dcc.Tab(label="Anomalies", value="anomalies"),
            dcc.Tab(label="Security Issues", value="security"),
            dcc.Tab(label="Compliance", value="compliance"),
        ]),
        
        html.Div(id="tab-content", children=[
            # Content will be updated by callbacks
        ])
    ], className="tabs-container")

def create_anomalies_section(data: Dict[str, Any]) -> html.Div:
    """Create anomalies section"""
    
    anomalies = data.get('anomalies', {})
    outliers = anomalies.get('outliers', [])
    anomaly_summary = anomalies.get('anomaly_summary', {})
    
    return html.Div([
        html.H2("Detected Anomalies"),
        
        html.Div([
            html.H3("Anomaly Summary"),
            html.P(f"Total Anomalies: {anomaly_summary.get('total_anomalies', 0)}"),
            
            html.Div([
                html.Div([
                    html.H4("High Risk"),
                    html.P(str(anomaly_summary.get('by_risk_level', {}).get('high', 0)))
                ], className="anomaly-stat"),
                
                html.Div([
                    html.H4("Medium Risk"),
                    html.P(str(anomaly_summary.get('by_risk_level', {}).get('medium', 0)))
                ], className="anomaly-stat"),
                
                html.Div([
                    html.H4("Low Risk"),
                    html.P(str(anomaly_summary.get('by_risk_level', {}).get('low', 0)))
                ], className="anomaly-stat"),
            ], className="anomaly-stats"),
        ], className="anomaly-summary"),
        
        html.Div([
            html.H3("Recent Outliers"),
            html.Table([
                html.Thead([
                    html.Tr([
                        html.Th("Entity"),
                        html.Th("Risk Level"),
                        html.Th("Description")
                    ])
                ]),
                html.Tbody([
                    html.Tr([
                        html.Td(outlier.get('entity', '')),
                        html.Td(outlier.get('risk_level', ''), 
                               className=f"risk-{outlier.get('risk_level', '')}"),
                        html.Td(outlier.get('description', ''))
                    ]) for outlier in outliers[:10]
                ])
            ]) if outliers else html.P("No outliers detected")
        ], className="outliers-table")
    ], className="anomalies-section")

def create_recommendations_section(data: Dict[str, Any]) -> html.Div:
    """Create recommendations section"""
    
    llm_insights = data.get('llm_insights', {})
    security_insights = llm_insights.get('security_insights', {})
    security_recommendations = security_insights.get('security_recommendations', [])
    
    return html.Div([
        html.H2("Recommendations"),
        
        html.Div([
            html.H3("Security Improvements"),
            html.Div([
                html.Div([
                    html.H4(rec.get('recommendation', '')),
                    html.P(rec.get('rationale', '')),
                    html.P(f"Priority: {rec.get('priority', '').title()}", 
                           className=f"priority-{rec.get('priority', 'medium')}")
                ], className="recommendation-card")
                for rec in security_recommendations[:5]
            ]) if security_recommendations else html.P("No recommendations available")
        ], className="recommendations-list")
    ], className="recommendations-section")

def register_callbacks(app: dash.Dash, data: Dict[str, Any]):
    """Register dashboard callbacks"""
    
    @callback(
        Output('tab-content', 'children'),
        Input('analysis-tabs', 'value')
    )
    def update_tab_content(active_tab):
        """Update tab content based on selected tab"""
        
        if active_tab == "risk-scores":
            return create_risk_scores_content(data)
        elif active_tab == "anomalies":
            return create_anomalies_content(data)
        elif active_tab == "security":
            return create_security_content(data)
        elif active_tab == "compliance":
            return create_compliance_content(data)
        
        return html.Div("Select a tab to view content")

def create_risk_scores_content(data: Dict[str, Any]) -> html.Div:
    """Create risk scores tab content"""
    
    risk_scores = data.get('risk_scores', {})
    
    return html.Div([
        html.H3("Detailed Risk Scores"),
        
        # Risk scores table
        html.Table([
            html.Thead([
                html.Tr([
                    html.Th("Entity"),
                    html.Th("Type"),
                    html.Th("Risk Score"),
                    html.Th("Risk Level")
                ])
            ]),
            html.Tbody([
                html.Tr([
                    html.Td(entity_name),
                    html.Td(entity_type.capitalize()),
                    html.Td(f"{entity_data.get('overall_score', 0):.3f}"),
                    html.Td(entity_data.get('risk_level', 'low'), 
                           className=f"risk-{entity_data.get('risk_level', 'low')}")
                ])
                for entity_type, entities in risk_scores.items()
                for entity_name, entity_data in entities.items()
            ])
        ], className="risk-table")
    ])

def create_anomalies_content(data: Dict[str, Any]) -> html.Div:
    """Create anomalies tab content"""
    
    anomalies = data.get('anomalies', {})
    
    return html.Div([
        html.H3("Anomaly Analysis"),
        
        html.Div([
            html.H4("Statistical Outliers"),
            html.Table([
                html.Thead([
                    html.Tr([
                        html.Th("Entity"),
                        html.Th("Risk Level"),
                        html.Th("Description"),
                        html.Th("Score")
                    ])
                ]),
                html.Tbody([
                    html.Tr([
                        html.Td(outlier.get('entity', '')),
                        html.Td(outlier.get('risk_level', '')),
                        html.Td(outlier.get('description', '')),
                        html.Td(f"{outlier.get('outlier_score', 0):.3f}")
                    ]) for outlier in anomalies.get('outliers', [])
                ])
            ]) if anomalies.get('outliers') else html.P("No outliers detected")
        ])
    ])

def create_security_content(data: Dict[str, Any]) -> html.Div:
    """Create security tab content"""
    
    llm_insights = data.get('llm_insights', {})
    security_insights = llm_insights.get('security_insights', {})
    
    return html.Div([
        html.H3("Security Analysis"),
        
        html.Div([
            html.H4("Critical Issues"),
            html.Ul([
                html.Li([
                    html.Strong(issue.get('issue', '')),
                    html.P(f"Severity: {issue.get('severity', '')}"),
                    html.P(f"Affected: {', '.join(issue.get('affected_entities', []))}")
                ]) for issue in security_insights.get('critical_issues', [])
            ]) if security_insights.get('critical_issues') else html.P("No critical issues")
        ]),
        
        html.Div([
            html.H4("Security Anti-Patterns"),
            html.Ul([
                html.Li([
                    html.Strong(pattern.get('pattern', '')),
                    html.P(pattern.get('description', '')),
                    html.P(f"Risk Level: {pattern.get('risk_level', '')}")
                ]) for pattern in security_insights.get('anti_patterns', [])
            ]) if security_insights.get('anti_patterns') else html.P("No anti-patterns detected")
        ])
    ])

def create_compliance_content(data: Dict[str, Any]) -> html.Div:
    """Create compliance tab content"""
    
    llm_insights = data.get('llm_insights', {})
    compliance_analysis = llm_insights.get('compliance_analysis', {})
    
    return html.Div([
        html.H3("Compliance Analysis"),
        
        html.Div([
            html.H4("Compliance Scores"),
            html.Table([
                html.Thead([
                    html.Tr([
                        html.Th("Standard"),
                        html.Th("Score"),
                        html.Th("Status")
                    ])
                ]),
                html.Tbody([
                    html.Tr([
                        html.Td(standard),
                        html.Td(f"{score:.1%}"),
                        html.Td("Good" if score >= 0.8 else "Needs Improvement")
                    ]) for standard, score in compliance_analysis.get('compliance_score', {}).get('by_standard', {}).items()
                ])
            ]) if compliance_analysis.get('compliance_score') else html.P("No compliance data available")
        ]),
        
        html.Div([
            html.H4("Compliance Gaps"),
            html.Ul([
                html.Li([
                    html.Strong(gap.get('standard', '')),
                    html.P(gap.get('gap', '')),
                    html.P(f"Risk Level: {gap.get('risk_level', '')}")
                ]) for gap in compliance_analysis.get('compliance_gaps', [])
            ]) if compliance_analysis.get('compliance_gaps') else html.P("No compliance gaps identified")
        ])
    ])

# Add CSS styles
app_css = """
.dashboard-header {
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    color: white;
    padding: 2rem;
    text-align: center;
    margin-bottom: 2rem;
}

.dashboard-title {
    margin: 0;
    font-size: 2.5rem;
}

.dashboard-subtitle {
    margin: 0.5rem 0 0 0;
    opacity: 0.9;
}

.dashboard-content {
    max-width: 1200px;
    margin: 0 auto;
    padding: 0 1rem;
}

.summary-cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem;
    margin-bottom: 2rem;
}

.summary-card {
    background: white;
    border-radius: 8px;
    padding: 1.5rem;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    text-align: center;
}

.metric-value {
    font-size: 2.5rem;
    font-weight: bold;
    margin: 0;
}

.metric-label {
    color: #666;
    margin: 0.5rem 0 0 0;
}

.risk-high { color: #dc3545; }
.risk-medium { color: #fd7e14; }
.risk-low { color: #28a745; }

.charts-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 2rem;
    margin-bottom: 2rem;
}

.chart-container {
    background: white;
    border-radius: 8px;
    padding: 1rem;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
}

.tabs-container {
    background: white;
    border-radius: 8px;
    padding: 1rem;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    margin-bottom: 2rem;
}

.anomalies-section, .recommendations-section {
    background: white;
    border-radius: 8px;
    padding: 1.5rem;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    margin-bottom: 2rem;
}

.anomaly-summary {
    margin-bottom: 2rem;
}

.anomaly-stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 1rem;
    margin-top: 1rem;
}

.anomaly-stat {
    text-align: center;
    padding: 1rem;
    background: #f8f9fa;
    border-radius: 8px;
}

.outliers-table table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 1rem;
}

.outliers-table th, .outliers-table td {
    border: 1px solid #ddd;
    padding: 0.75rem;
    text-align: left;
}

.recommendation-card {
    background: #f8f9fa;
    border-left: 4px solid #007bff;
    padding: 1rem;
    margin-bottom: 1rem;
    border-radius: 0 8px 8px 0;
}

.priority-critical { border-left-color: #dc3545; }
.priority-high { border-left-color: #fd7e14; }
.priority-medium { border-left-color: #ffc107; }
.priority-low { border-left-color: #28a745; }

.dashboard-footer {
    text-align: center;
    padding: 2rem;
    border-top: 1px solid #ddd;
    margin-top: 3rem;
    color: #666;
}

.risk-table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 1rem;
}

.risk-table th, .risk-table td {
    border: 1px solid #ddd;
    padding: 0.75rem;
    text-align: left;
}

.risk-table th {
    background-color: #f2f2f2;
}
"""

if __name__ == "__main__":
    app = create_dashboard_app()
    app.run_server(debug=True)
