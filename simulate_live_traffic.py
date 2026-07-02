import os
import time
import random
from datetime import datetime

def simulate_traffic(file_path="data/sample_auth.log", num_events=100, delay=1.0):
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    
    normal_ips = [f"192.168.1.{i}" for i in range(10, 50)]
    brute_force_ip = "10.99.88.77"
    invalid_surge_ip = "172.16.55.55"
    users = ["admin", "root", "ubuntu", "nginx", "postgres", "db_admin", "dev"]
    
    print(f"[*] Starting live traffic simulation on {file_path}...")
    print(f"[*] Injecting {num_events} events with a ~{delay}s delay.")
    
    with open(file_path, 'a') as f:
        for i in range(num_events):
            now = datetime.now()
            day_str = now.strftime("%d").lstrip("0").rjust(2)
            ts_str = now.strftime(f"%b {day_str} %H:%M:%S")
            
            # Inject a sudden burst
            if i == 10:
                print(f"\n[*] INJECTING: SSH Brute Force from {brute_force_ip}...")
                for _ in range(25):
                    f.write(f"{ts_str} myserver sshd[{random.randint(100, 999)}]: Failed password for root from {brute_force_ip} port {random.randint(10000, 60000)} ssh2\n")
                f.flush()
                time.sleep(1)
                continue
                
            if i == 25:
                print(f"\n[*] INJECTING: Invalid User Spray from {invalid_surge_ip}...")
                for _ in range(20):
                    f.write(f"{ts_str} myserver sshd[{random.randint(100, 999)}]: Invalid user {random.choice(users)} from {invalid_surge_ip} port {random.randint(10000, 60000)}\n")
                f.flush()
                time.sleep(1)
                continue
            
            # Normal traffic
            ip = random.choice(normal_ips)
            user = random.choice(["admin", "ubuntu", "dev"])
            if random.random() < 0.9: # success
                msg = f"Accepted publickey for {user} from {ip} port {random.randint(10000, 60000)} ssh2"
            else: # failure
                msg = f"Failed password for {user} from {ip} port {random.randint(10000, 60000)} ssh2"
                
            f.write(f"{ts_str} myserver sshd[{random.randint(100, 999)}]: {msg}\n")
            f.flush()
            
            # Print a dot to show progress
            print(".", end="", flush=True)
            
            # Wait before next event
            time.sleep(random.uniform(delay * 0.5, delay * 1.5))
            
    print("\n[*] Simulation complete.")

if __name__ == "__main__":
    simulate_traffic(delay=0.5)
