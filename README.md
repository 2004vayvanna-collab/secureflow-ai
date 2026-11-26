# SecureFlow AI

**Intelligent DevSecOps Platform with Multi-Agent AI and Exploit Intelligence**

## Project Overview

SecureFlow AI is a web-based platform designed to help developers and DevSecOps engineers analyze CI/CD pipelines, inspect security findings, and assess software release readiness.

The platform also includes an independent Exploit Intelligence module powered by a custom-trained machine-learning model.

## Main Features

### 1. DevSecOps Intelligence
- GitHub Actions pipeline monitoring
- Build and test result analysis
- Semgrep and Trivy security findings
- AI-assisted troubleshooting
- Release-readiness recommendations

### 2. Exploit Intelligence
- CVE vulnerability lookup
- NVD vulnerability information
- CVSS, EPSS, and CISA KEV comparison
- Custom-trained ML vulnerability ranking
- Explainable ML predictions

## Technology Stack

- Python
- Streamlit
- GitHub Actions
- Semgrep and Trivy
- LangGraph and Ollama
- scikit-learn
- SQLite
- Docker

## Current Development Status

**Version: 0.1 — Initial prototype**

The Streamlit website foundation is implemented.

GitHub integration, security analysis, AI agents, and machine-learning features are planned for subsequent milestones.

## Running the Application

Create and activate a Python virtual environment, install the dependencies, and run:

```bash
python -m pip install -r requirements.txt
python -m streamlit run app/main.py
```

Open `http://localhost:8501` in your browser.

## Development Approach

The project is developed incrementally, with separate milestones for each major feature.

## License

License to be determined.