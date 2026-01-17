import re
from collections import defaultdict
from datetime import datetime

def get_recommendation(attack_type, severity):
    if attack_type == "Brute Force Attack":
        return "Block IP, enable MFA, review firewall rules"
    elif attack_type == "Credential Stuffing":
        return "Force password reset, lock affected accounts"
    elif attack_type == "Targeted User Attack":
        return "Monitor user account, enforce strong password"
    else:
        return "No immediate action required"

def analyze_log(file_path, threshold=3, time_window_minutes=5):
    ip_attempts = defaultdict(list)
    ip_users = defaultdict(set)

    pattern = (
        r'(?P<time>\w+\s+\d+\s+\d+:\d+:\d+).*'
        r'Failed password for (invalid user )?(?P<user>\w+) from '
        r'(?P<ip>\d+\.\d+\.\d+\.\d+)'
    )

    with open(file_path, "r") as file:
        for line in file:
            match = re.search(pattern, line)
            if match:
                time_obj = datetime.strptime(match.group("time"), "%b %d %H:%M:%S")
                ip = match.group("ip")
                user = match.group("user")

                ip_attempts[ip].append(time_obj)
                ip_users[ip].add(user)

    incidents = []

    for ip, times in ip_attempts.items():
        times.sort()
        count = len(times)
        duration = (times[-1] - times[0]).seconds / 60
        unique_users = len(ip_users[ip])

        if count >= threshold and duration <= time_window_minutes:
            attack_type = "Brute Force Attack"
            severity = "High"
        elif unique_users >= threshold:
            attack_type = "Credential Stuffing"
            severity = "High"
        elif count >= threshold and unique_users == 1:
            attack_type = "Targeted User Attack"
            severity = "Medium"
        else:
            continue

        incidents.append({
            "IP Address": ip,
            "Failed Attempts": count,
            "Users Targeted": ", ".join(ip_users[ip]),
            "Duration (mins)": round(duration, 2),
            "Attack Type": attack_type,
            "Severity": severity,
            "Recommendation": get_recommendation(attack_type, severity)
        })

    return incidents
