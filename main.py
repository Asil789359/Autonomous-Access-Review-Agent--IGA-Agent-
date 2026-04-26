#!/usr/bin/env python3
"""
Autonomous Access Review Agent (IGA Agent)
Main entry point for the application
"""

import typer
import asyncio
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from src.core.iga_agent import IGAAgent
from src.dashboard.app import create_dashboard_app

console = Console()
app = typer.Typer(help="Autonomous Access Review Agent - AI-powered permission analysis")

@app.command()
def scan_iam(
    output_file: str = typer.Option("data/iam_scan_results.json", "--output", "-o", help="Output file for scan results"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output")
):
    """Scan AWS IAM permissions and access patterns"""
    console.print(Panel.fit("🔍 Scanning AWS IAM Permissions", style="bold blue"))
    
    agent = IGAAgent()
    results = asyncio.run(agent.scan_iam_permissions())
    
    if verbose:
        display_scan_results(results)
    
    # Save results
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)
    agent.save_results(results, output_file)
    
    console.print(f"✅ Scan complete. Results saved to {output_file}")

@app.command()
def risk_assessment(
    input_file: str = typer.Option("data/iam_scan_results.json", "--input", "-i", help="Input file with scan results"),
    output_file: str = typer.Option("data/risk_assessment.json", "--output", "-o", help="Output file for risk assessment")
):
    """Perform risk assessment on scanned permissions"""
    console.print(Panel.fit("⚡ Performing Risk Assessment", style="bold yellow"))
    
    agent = IGAAgent()
    results = agent.load_results(input_file)
    risk_analysis = asyncio.run(agent.analyze_risks(results))
    
    display_risk_assessment(risk_analysis)
    
    # Save results
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)
    agent.save_results(risk_analysis, output_file)
    
    console.print(f"✅ Risk assessment complete. Results saved to {output_file}")

@app.command()
def compliance_report(
    input_file: str = typer.Option("data/risk_assessment.json", "--input", "-i", help="Input file with risk analysis"),
    output_file: str = typer.Option("reports/compliance_report.html", "--output", "-o", help="Output file for compliance report")
):
    """Generate SOC2 compliance report"""
    console.print(Panel.fit("📊 Generating Compliance Report", style="bold green"))
    
    agent = IGAAgent()
    risk_data = agent.load_results(input_file)
    report = asyncio.run(agent.generate_compliance_report(risk_data))
    
    # Save report
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, 'w') as f:
        f.write(report)
    
    console.print(f"✅ Compliance report generated. Open {output_file} to view")

@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host", help="Host to bind to"),
    port: int = typer.Option(8050, "--port", "-p", help="Port to run on"),
    debug: bool = typer.Option(False, "--debug", help="Enable debug mode")
):
    """Start the web dashboard"""
    console.print(Panel.fit("🚀 Starting Web Dashboard", style="bold magenta"))
    
    dashboard_app = create_dashboard_app()
    console.print(f"🌐 Dashboard starting on http://{host}:{port}")
    console.print("📊 Access the dashboard to view permission analysis and reports")
    
    dashboard_app.run_server(host=host, port=port, debug=debug)

@app.command()
def full_scan(
    output_dir: str = typer.Option("data", "--output-dir", "-o", help="Output directory for all results"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output")
):
    """Run complete scan and analysis pipeline"""
    console.print(Panel.fit("🔄 Running Complete Analysis Pipeline", style="bold cyan"))
    
    agent = IGAAgent()
    
    # Step 1: Scan IAM
    console.print("Step 1: Scanning IAM permissions...")
    scan_results = asyncio.run(agent.scan_iam_permissions())
    scan_file = f"{output_dir}/iam_scan_results.json"
    agent.save_results(scan_results, scan_file)
    
    if verbose:
        display_scan_results(scan_results)
    
    # Step 2: Risk Assessment
    console.print("Step 2: Performing risk assessment...")
    risk_analysis = asyncio.run(agent.analyze_risks(scan_results))
    risk_file = f"{output_dir}/risk_assessment.json"
    agent.save_results(risk_analysis, risk_file)
    
    display_risk_assessment(risk_analysis)
    
    # Step 3: Generate Compliance Report
    console.print("Step 3: Generating compliance report...")
    report = asyncio.run(agent.generate_compliance_report(risk_analysis))
    report_file = f"{output_dir}/compliance_report.html"
    
    Path(report_file).parent.mkdir(parents=True, exist_ok=True)
    with open(report_file, 'w') as f:
        f.write(report)
    
    console.print(f"✅ Complete pipeline finished!")
    console.print(f"📁 Results saved to {output_dir}/")
    console.print(f"📊 Open {report_file} to view the compliance report")

def display_scan_results(results):
    """Display scan results in a formatted table"""
    table = Table(title="IAM Scan Results")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="magenta")
    
    table.add_row("Total Users", str(results.get('total_users', 0)))
    table.add_row("Total Roles", str(results.get('total_roles', 0)))
    table.add_row("Total Policies", str(results.get('total_policies', 0)))
    table.add_row("High Risk Users", str(results.get('high_risk_users', 0)))
    
    console.print(table)

def display_risk_assessment(risk_analysis):
    """Display risk assessment results"""
    table = Table(title="Risk Assessment Summary")
    table.add_column("Risk Level", style="cyan")
    table.add_column("Count", style="magenta")
    table.add_column("Percentage", style="yellow")
    
    total = sum(risk_analysis.get('risk_distribution', {}).values())
    for level, count in risk_analysis.get('risk_distribution', {}).items():
        percentage = (count / total * 100) if total > 0 else 0
        table.add_row(level, str(count), f"{percentage:.1f}%")
    
    console.print(table)

if __name__ == "__main__":
    app()
