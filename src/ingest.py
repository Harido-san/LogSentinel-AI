import re
import pandas as pd
from datetime import datetime

def parse_auth_logs(log_lines):
    """
    Parses raw Linux auth.log lines and returns a Pandas DataFrame.
    """
    # Regex to match standard auth log formats, e.g.:
    # Jul  2 14:32:10 server sshd[123]: Failed password for invalid user admin from 192.168.1.50 port 49152 ssh2
    
    log_pattern = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<hostname>\S+)\s+"
        r"(?P<process>[a-zA-Z0-9_\-]+)\[\d+\]:\s+"
        r"(?P<message>.*)$"
    )

    data = []
    current_year = datetime.now().year

    for line in log_lines:
        line = line.strip()
        if not line:
            continue
            
        match = log_pattern.match(line)
        if not match:
            continue
            
        timestamp_str = match.group('timestamp')
        process = match.group('process')
        message = match.group('message')
        
        # Try to parse timestamp
        try:
            ts = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            ts = pd.NaT

        source_ip = None
        target_user = None
        is_failed = 0
        is_accepted = 0
        is_invalid_user = 0

        # IP extraction
        ip_match = re.search(r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})", message)
        if ip_match:
            source_ip = ip_match.group('ip')

        # User extraction and flags
        if "Failed password" in message:
            is_failed = 1
            user_match = re.search(r"for (?:invalid user )?(?P<user>\S+) from", message)
            if user_match:
                target_user = user_match.group('user')
            if "invalid user" in message:
                is_invalid_user = 1
        elif "Accepted" in message:
            is_accepted = 1
            user_match = re.search(r"for (?P<user>\S+) from", message)
            if user_match:
                target_user = user_match.group('user')
        elif "Invalid user" in message:
            is_invalid_user = 1
            is_failed = 1
            user_match = re.search(r"Invalid user (?P<user>\S+) from", message)
            if user_match:
                target_user = user_match.group('user')

        # Fallback for target_user
        if target_user is None and source_ip is not None:
            target_user = "unknown"

        if source_ip:
            data.append({
                "timestamp": ts,
                "process": process,
                "source_ip": source_ip,
                "target_user": target_user,
                "is_failed": is_failed,
                "is_accepted": is_accepted,
                "is_invalid_user": is_invalid_user
            })

    df = pd.DataFrame(data)
    if not df.empty:
        df['timestamp'] = pd.to_datetime(df['timestamp'])
    return df
