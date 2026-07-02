import time
import os
import pandas as pd
from datetime import datetime, timedelta
import sys

# Add parent directory to path so we can import src
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.ingest import parse_auth_logs
from src.features import engineer_features
from src.model import load_model, detect_anomalies

def tail_file(file_path):
    """Generator that yields new lines appended to a file (like `tail -f`)."""
    with open(file_path, 'r') as f:
        # Go to the end of the file
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line

def live_monitor(log_file="data/sample_auth.log", window_minutes=5):
    print("[*] Loading LogSentinel-AI model...")
    try:
        model, scaler = load_model()
    except Exception as e:
        print(f"[!] Error loading model: {e}")
        print("[!] Please run main.py first to train the baseline model.")
        return
        
    print(f"[*] Started live monitoring on {log_file} (Rolling window: {window_minutes}m)")
    print("="*50)
    
    # In-memory queue of recent parsed events (as dictionaries)
    event_queue = []
    
    for line in tail_file(log_file):
        # Parse the single line
        df = parse_auth_logs([line])
        if df.empty:
            continue
            
        event_dict = df.iloc[0].to_dict()
        event_queue.append(event_dict)
        
        # Current time of the latest event
        current_time = event_dict['timestamp']
        if pd.isna(current_time):
            current_time = datetime.now() # Fallback
            
        cutoff_time = current_time - timedelta(minutes=window_minutes)
        
        # Prune old events
        event_queue = [e for e in event_queue if e['timestamp'] >= cutoff_time]
        
        # Extract IP to calculate features for
        source_ip = event_dict.get('source_ip')
        if not source_ip:
            continue
            
        # Create a dataframe for the current window of events
        window_df = pd.DataFrame(event_queue)
        
        # Engineer features for this window
        features_df = engineer_features(window_df)
        
        # Filter features to just the IP that generated this event
        ip_features = features_df[features_df['source_ip'] == source_ip]
        if ip_features.empty:
            continue
            
        # Detect anomalies
        results = detect_anomalies(model, scaler, ip_features)
        
        # Check if anomalous
        if results.iloc[0]['anomaly_flag'] == -1:
            severity = results.iloc[0]['severity_score']
            attempts = results.iloc[0]['total_attempts']
            failures = results.iloc[0]['total_failures']
            invalid = results.iloc[0]['invalid_user_count']
            
            # Print alert
            ts_str = current_time.strftime("%H:%M:%S")
            print(f"[{ts_str}] [ALERT] High-Severity Threat Detected from {source_ip}!")
            print(f"           Severity: {severity:.2f} | Attempts: {attempts} | Failures: {failures} | Invalid Users: {invalid}")

if __name__ == "__main__":
    live_monitor()
