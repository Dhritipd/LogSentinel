# 🛡️ LogSentinel – SOC-Style Security Log Analyzer

**Detect. Classify. Respond.**

LogSentinel is a Python-based cybersecurity project that analyzes Linux authentication logs to detect and classify suspicious login activities such as brute-force and credential-based attacks. It correlates IP addresses, usernames, and timestamps to assess severity and support incident response through an interactive Streamlit dashboard.

---

## 🔍 Key Features
- Linux authentication log analysis (`auth.log`, `secure`)
- Brute-force, credential stuffing, and targeted attack detection
- Time-window based correlation
- Attack classification with severity levels
- Incident response recommendations
- SOC-style interactive dashboard using Streamlit
- Downloadable incident report

---

## 🛠️ Tech Stack
- **Programming Language:** Python  
- **Frontend:** Streamlit  
- **Core Concepts:** Log analysis, rule-based detection, incident response  

---

## 📂 Project Structure
LogSentinel/
│
├── app.py # Streamlit dashboard
├── log_analyzer.py # Log parsing & detection logic
├── report_generator.py # Incident report generation
├── auth.log # Sample Linux authentication log
├── requirements.txt # Project dependencies
├── README.md # Project documentation
└── .gitignore

---

## 👨‍💻 Author

**Dhriti Prasad**

##⭐ **Support**

If you found this project useful, consider giving it a ⭐ on GitHub!

## ▶ How to Run the Project

### 1️⃣ Install Dependencies
```bash
pip install -r requirements.txt

---
