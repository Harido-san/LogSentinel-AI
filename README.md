# LogSentinel-AI 🛡️🤖

An intelligent, unsupervised machine learning pipeline designed to parse unstructured Linux system logs, extract deep behavioral features, and identify real-time infrastructure threats and zero-day anomalies.

## 🚀 Overview

Enterprise infrastructure scale generates millions of system event logs daily. Traditional rule-based security mechanisms (SIEMs) fail to detect complex, slow-brute-force attacks, multi-vector intrusions, or malicious internal behaviors. 

`LogSentinel-AI` addresses this bottleneck by transforming raw, unstructured Linux authentication data (`/var/log/auth.log`) into clean numerical feature vectors. By training an unsupervised **Isolation Forest** machine learning model on baseline operational telemetry, the engine detects anomalies based on statistical deviation—isolating hidden threat profiles without requiring pre-labeled attack datasets.

## 🏗️ Core Architecture & Data Pipeline

```text
[ Raw Linux auth.log ] 
          │
          ▼
[ High-Performance Regex Parser ] ──► Extracts: Timestamp, Host, Process, Target User, Source IP
          │
          ▼
[ Feature Engineering Engine ]    ──► Calculates: Time-density spikes, Multi-IP concurrency, Failure ratios
          │
          ▼
[ Isolation Forest ML Model ]     ──► Flags statistical outliers (Anomalies)
          │
          ▼
[ Actionable Alert Dispatcher ]   ──► Outputs structured JSON incident records for SOC/DevOps triage
