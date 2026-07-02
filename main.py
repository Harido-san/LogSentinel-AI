import os
import random
from datetime import datetime, timedelta
from src.ingest import parse_auth_logs
from src.features import engineer_features
from src.model import train_model, detect_anomalies, save_model

def generate_mock_logs(file_path, num_lines=1000):
    """
    Generates a mock Linux auth.log file with normal traffic and injected anomalies.
    """
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    
    now = datetime.now()
    normal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
    brute_force_ip = "10.9.8.7"
    invalid_surge_ip = "172.16.0.5"
    
    users = ["admin", "root", "ubuntu", "nginx", "postgres", "db_admin", "dev"]
    
    lines = []
    
    print(f"[*] Generating {num_lines} mock log entries...")
    
    for i in range(num_lines):
        ts = now - timedelta(minutes=num_lines - i)
        # Using a fixed width day can be tricky if it's 1-9, but %d zero-pads it which is fine for our mock
        # Real auth logs use %e (space padded), so we simulate it:
        day_str = ts.strftime("%d").lstrip("0").rjust(2)
        ts_str = ts.strftime(f"%b {day_str} %H:%M:%S")
        
        # 95% Normal Traffic
        if random.random() < 0.95:
            ip = random.choice(normal_ips)
            user = random.choice(["admin", "ubuntu", "dev"])
            if random.random() < 0.8: # mostly successes
                msg = f"Accepted publickey for {user} from {ip} port {random.randint(10000, 60000)} ssh2"
            else: # occasional failure
                msg = f"Failed password for {user} from {ip} port {random.randint(10000, 60000)} ssh2"
        else:
            # 5% Attack Traffic
            if random.random() < 0.5:
                # SSH Brute Force
                user = "root"
                msg = f"Failed password for {user} from {brute_force_ip} port {random.randint(10000, 60000)} ssh2"
            else:
                # Invalid user surge
                user = random.choice(users)
                msg = f"Invalid user {user} from {invalid_surge_ip} port {random.randint(10000, 60000)}"
                
        lines.append(f"{ts_str} myserver sshd[{random.randint(100, 999)}]: {msg}\n")
        
    with open(file_path, 'w') as f:
        f.writelines(lines)
        
    print(f"[+] Mock logs saved to {file_path}")

def main():
    log_file = "data/sample_auth.log"
    
    if not os.path.exists(log_file):
        generate_mock_logs(log_file, num_lines=2000)
        
    print(f"[*] Reading logs from {log_file}...")
    with open(log_file, 'r') as f:
        log_lines = f.readlines()
        
    print("[*] Ingesting and parsing logs...")
    raw_df = parse_auth_logs(log_lines)
    print(f"[+] Parsed {len(raw_df)} log entries.")
    
    print("[*] Engineering behavioral features...")
    features_df = engineer_features(raw_df)
    print(f"[+] Extracted features for {len(features_df)} unique IPs.")
    
    print("[*] Training Isolation Forest model...")
    # Using the same dataset for training and detection for demonstration purposes
    model, scaler = train_model(features_df, contamination=0.1)
    
    # Save the model for live monitoring
    print("[*] Saving model for live monitoring...")
    save_model(model, scaler)
    print("[+] Model saved to models/iso_forest.pkl")
    
    print("[*] Detecting anomalies...")
    results_df = detect_anomalies(model, scaler, features_df)
    
    anomalies = results_df[results_df['anomaly_flag'] == -1]
    
    print("\n" + "="*50)
    print("[*] LogSentinel-AI Threat Report")
    print("="*50)
    print(f"Total IPs analyzed: {len(results_df)}")
    print(f"Anomalous IPs detected: {len(anomalies)}\n")
    
    if not anomalies.empty:
        print("[!] High-Severity Threats:")
        for idx, row in anomalies.iterrows():
            print(f"  - IP: {row['source_ip']:<15} | Severity: {row['severity_score']:.2f} | "
                  f"Attempts: {row['total_attempts']:>3} | Failures: {row['total_failures']:>3} | "
                  f"Invalid Users: {row['invalid_user_count']:>2}")
    else:
        print("[+] No significant anomalies detected.")
    print("="*50)

if __name__ == "__main__":
    main()
