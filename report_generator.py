def generate_report(incidents, filename="incident_report.txt"):
    with open(filename, "w") as f:
        f.write("SECURITY INCIDENT REPORT\n")
        f.write("=" * 25 + "\n\n")

        for inc in incidents:
            f.write(f"IP Address: {inc['IP Address']}\n")
            f.write(f"Attack Type: {inc['Attack Type']}\n")
            f.write(f"Severity: {inc['Severity']}\n")
            f.write(f"Failed Attempts: {inc['Failed Attempts']}\n")
            f.write(f"Users Targeted: {inc['Users Targeted']}\n")
            f.write(f"Attack Duration: {inc['Duration (mins)']} minutes\n\n")
            f.write("Recommended Action:\n")
            f.write(f"{inc['Recommendation']}\n")
            f.write("-" * 40 + "\n")
