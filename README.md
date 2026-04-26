# Autonomous Access Review Agent (IGA Agent)

An AI-powered agent that automatically scans user roles and permissions, detects over-privileged access, and suggests revocations for improved security and compliance.

## 🚀 Features

- **AWS IAM Integration**: Automatically scan user roles and permissions
- **Graph Analysis**: Visualize and analyze permission relationships
- **Anomaly Detection**: Identify over-privileged access patterns
- **LLM Reasoning**: AI-powered analysis of permission risks
- **Risk Scoring**: Quantify risk levels (admin access, unused permissions)
- **Compliance Reports**: Auto-generate SOC2 style reports
- **Web Dashboard**: Interactive visualization and management interface

## 🛠️ Tech Stack

- **IAM**: AWS IAM
- **Graph Analysis**: NetworkX
- **Anomaly Detection**: Scikit-learn
- **LLM**: OpenAI GPT
- **Web Framework**: FastAPI + Dash
- **Data Processing**: Pandas, NumPy

## 📦 Installation

```bash
pip install -r requirements.txt
```

## 🔧 Configuration

Create a `.env` file with your AWS credentials and OpenAI API key:

```env
AWS_ACCESS_KEY_ID=your_aws_access_key
AWS_SECRET_ACCESS_KEY=your_aws_secret_key
AWS_DEFAULT_REGION=us-east-1
OPENAI_API_KEY=your_openai_api_key
```

## 🚀 Quick Start

```bash
python main.py --scan-iam --generate-report
```

## 📊 Usage

### Command Line Interface

```bash
# Scan AWS IAM permissions
python main.py scan-iam

# Generate risk assessment
python main.py risk-assessment

# Create compliance report
python main.py compliance-report

# Start web dashboard
python main.py dashboard
```

### Python API

```python
from iga_agent import IGAAgent

agent = IGAAgent()
results = agent.scan_permissions()
report = agent.generate_compliance_report(results)
```

## 📈 Reports

The agent generates comprehensive reports including:
- Risk scoring matrix
- Over-privileged user identification
- Permission usage analytics
- SOC2 compliance status
- Revocation recommendations

## 🔒 Security

- All AWS credentials are handled securely via environment variables
- Permission data is processed locally
- No sensitive data is transmitted to external services (except LLM analysis)

## 📝 License

MIT License - see LICENSE file for details
