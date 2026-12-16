# RIK0SEC ML-WAF

**Machine Learning-Based Web Attack Detection Prototype**

RIK0SEC ML-WAF is an academic cybersecurity project that applies
machine learning to classify HTTP request patterns into normal
requests and common web attack categories.

The application combines a Flask web interface with a
TF-IDF and LinearSVC classification pipeline.

## Features

- HTTP request analysis through a web interface.
- Standalone payload and raw HTTP request input modes.
- Classification of five categories:
  - Valid
  - SQL Injection (SQLi)
  - Cross-Site Scripting (XSS)
  - Command Injection (CMDi)
  - Path Traversal
- Detection history stored locally using SQLite.
- Model performance visualization.
- Automated tests for parser, model, and API functionality.

## Technology Stack

- Python
- Flask
- Scikit-learn
- TF-IDF Vectorizer
- LinearSVC
- SQLite
- HTML, CSS, JavaScript
- Chart.js
- Jupyter Notebook

## Machine Learning Pipeline

The model uses character-level TF-IDF features with a LinearSVC
classifier.

Main configuration:

- Character n-grams: 1–3
- Maximum features: 100,000
- Minimum document frequency: 2
- Sublinear TF: enabled
- Classifier: LinearSVC
- Class weighting: balanced
- Training/testing split: 80/20
- Random state: 42

## Model Evaluation

Evaluation results on the held-out test dataset:

| Metric | Result |
|---|---:|
| Accuracy | 99.78% |
| Macro Precision | 99.58% |
| Macro Recall | 99.46% |
| Macro F1-Score | 99.52% |

Dataset summary:

- Original records: 90,253
- Records after cleaning: 81,157
- Training records: 64,925
- Testing records: 16,232
- Classes: 5

These results describe performance on the project's test dataset.
They do not guarantee equivalent performance on real-world traffic.

## Application Screenshots

### Dashboard
![Dashboard](documentation/screenshots/dashboard.png)

### HTTP Request Analyzer
![Analyzer](documentation/screenshots/analyzer.png)

### Analyzer Result
![Analyzer Result](documentation/screenshots/analyzer-result.png)

### Detection History
![Detection History](documentation/screenshots/history.png)

### Model Performance
![Model Performance](documentation/screenshots/performance.png)

### About Model
![About Model](documentation/screenshots/about.png)

## Project Structure

```text
RIK0SEC-ML-WAF/
├── app.py
├── config.py
├── README.md
├── requirements.txt
├── pytest.ini
├── dataset/
├── documentation/
│   ├── Laporan_Final_UAS_RIK0SEC_ML_WAF.docx
│   ├── REFERENCES.md
│   └── screenshots/
├── models/
│   ├── rik0sec_ml_waf_model.joblib
│   └── model_metrics.json
├── notebooks/
│   └── RIK0SEC_ML_WAF_Training.ipynb
├── results/
├── tests/
└── waf_web/
```

## Installation

Python 3.12 is recommended for the training environment used
to create the model.

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/RIK0SEC-ML-WAF.git
cd RIK0SEC-ML-WAF
```

Create and activate a virtual environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

## Run the Application

```bash
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

The application uses local SQLite storage for detection history.
Runtime database files are generated locally and are not included
in the repository.

## Run Tests

```bash
python -m pytest -q
```

The project test suite contains 56 automated tests.

## Training Notebook

The training workflow is available in:

`notebooks/RIK0SEC_ML_WAF_Training.ipynb`

The original dataset files are not redistributed in this repository.
Use an appropriately licensed dataset and follow its source terms
when reproducing the training workflow.

## Architecture Overview

```mermaid
flowchart TD
    A[User] --> B[Flask Web Interface]
    B --> C[HTTP Request Analyzer]
    C --> D[Request Parser]
    D --> E[TF-IDF Feature Extraction]
    E --> F[LinearSVC Classifier]
    F --> G[Classification Result]
    G --> H[Detection History - SQLite]
    G --> I[Web Dashboard]
```

## Limitations and Disclaimer

RIK0SEC ML-WAF is an academic learning prototype for local
HTTP request analysis and machine learning classification.

It is not a production-ready Web Application Firewall.
It does not operate as an inline network traffic filter and
does not automatically block live requests.

Model predictions depend on the training dataset and may produce
false positives or false negatives. Do not rely on this prototype
as the sole security control for a real application.

## References

See [documentation/REFERENCES.md](documentation/REFERENCES.md)
for project references and acknowledgements.

## Academic Project

Developed as an academic project in Information Technology
Systems, Faculty of Engineering and Computer Science,
Universitas Muhammadiyah Kotabumi (UMKO).

**Project:** RIK0SEC ML-WAF
**Author:** Riko Nugroho

---

*Built for cybersecurity and machine learning learning purposes.*
