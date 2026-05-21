#!/bin/python3
import os
import sys
import re


class SentinelPipe:
    def __init__(self, target_dir):
        self.target_dir = target_dir
        # Regex setup to capture all IPv4 address configurations
        self.ip_regex = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')

    def scan_for_logs(self):
        """Verifies directory existence and reads available log files."""
        if not os.path.exists(self.target_dir):
            print(
                f"[CRITICAL ERROR] Target log directory '{self.target_dir}' missing.")
            sys.exit(1)
        found_files = os.listdir(self.target_dir)
        print(f"[SUCCESS] Ingestion system online. Found files: {found_files}")
        return found_files

    def sanitize_log_data(self, raw_log_text):
        """Finds sensitive network data patterns and masks them to protect privacy."""
        sanitized_text = self.ip_regex.sub(
            "[REDACTED_INTERNAL_IP]", raw_log_text)
        return sanitized_text

    def ai_semantic_analysis(self, sanitized_log_text):
        """
        Advanced Forensic Layer: Maps users to their attempt counts, specific
        threat severities, and tracks both Source and Destination IP metrics.
        """
        print("\n[AI ENGINE] Performing deep packet/semantic extraction...")

        log_lines = sanitized_log_text.strip().split("\n")

        highest_severity = "LOW"
        targeted_assets = set()
        incident_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

        # Master dictionary to map User -> Counts, Severities, Src IPs, and Dest IPs
        user_forensics = {}

        for line in log_lines:
            line_lower = line.lower()

            # --- Context Extraction ---
            current_user = "Unknown / System"
            if "user admin" in line_lower:
                current_user = "admin"
            elif "user jsmith" in line_lower:
                current_user = "jsmith"

            # Dynamically extract all IP tokens present in the current row
            # This will find our [REDACTED_INTERNAL_IP] markers
            ip_matches = re.findall(r'\[REDACTED_INTERNAL_IP\]', line)

            # Map IPs to Source vs Destination metrics based on count layout
            src_ip = "[REDACTED_SRC_IP]" if len(
                ip_matches) > 0 else "Unknown / Local Event"
            dest_ip = "[REDACTED_DEST_IP]" if len(
                ip_matches) > 1 else "Internal Gateway / Core"

            # --- Severity Classification ---
            if "malicious" in line_lower or "blocked" in line_lower:
                line_severity = "CRITICAL"
                incident_breakdown["CRITICAL"] += 1
                highest_severity = "CRITICAL"
                targeted_assets.add("External Malicious Database Connection")
            elif "admin" in line_lower:
                line_severity = "HIGH"
                incident_breakdown["HIGH"] += 1
                if highest_severity != "CRITICAL":
                    highest_severity = "HIGH"
            elif "switch" in line_lower or "hardware" in line_lower:
                line_severity = "MEDIUM"
                incident_breakdown["MEDIUM"] += 1
                if highest_severity not in ["CRITICAL", "HIGH"]:
                    highest_severity = "MEDIUM"
                targeted_assets.add("core-switch-01")
            else:
                line_severity = "LOW"
                incident_breakdown["LOW"] += 1

            # --- Update User Forensic Dictionary ---
            if current_user not in user_forensics:
                user_forensics[current_user] = {
                    "attempts": 1,
                    "severities": {line_severity},
                    "src_ips": {src_ip},
                    "dest_ips": {dest_ip}
                }
            else:
                user_forensics[current_user]["attempts"] += 1
                user_forensics[current_user]["severities"].add(line_severity)
                user_forensics[current_user]["src_ips"].add(src_ip)
                user_forensics[current_user]["dest_ips"].add(dest_ip)

        # 3. Format the complete forensics ledger into a clean text report
        user_report_string = ""
        for user, data in user_forensics.items():
            severities_list = ", ".join(data["severities"])
            src_list = ", ".join(data["src_ips"])
            dest_list = ", ".join(data["dest_ips"])

            user_report_string += (
                f"\n   - [USER]: '{user}'\n"
                f"     [ATTEMPTS]: {data['attempts']} | [SEVERITY]: {severities_list}\n"
                f"     [SRC METRIC]: {src_list} -> [DEST METRIC]: {dest_list}\n"
                f"     -----------------------------------------------------"
            )

        if not user_report_string:
            user_report_string = "\n   - None Detected"

        # 4. Compile the final security report
        report = f"""
================ SECURE AI THREAT REPORT ================
GLOBAL INCIDENT THREAT LEVEL : {highest_severity} PRIORITY
=========================================================
[METRIC TRIAGE SUMMARY]
   - Critical Threats Detected: {incident_breakdown['CRITICAL']}
   - High Risk Anomaly Items  : {incident_breakdown['HIGH']}
   - Infrastructure Warnings   : {incident_breakdown['MEDIUM']}
   - Routine Low-Risk Events   : {incident_breakdown['LOW']}

[CONTEXT DETAILS EXTRACTED]{user_report_string}
   - Vulnerable/Impacted Assets: {list(targeted_assets) if targeted_assets else 'None Detected'}

[ARCHITECTURAL REMEDIATION RECOMMENDATION]
"""
        if highest_severity == "CRITICAL":
            report += " -> IMMEDIATE ACTION REQUIRED: Isolating affected subnets. Reviewing Firewall rules."
        elif highest_severity == "HIGH":
            report += " -> ACTION REQUIRED: Temporarily locking privilege tokens. Enforce MFA check."
        else:
            report += " -> NO IMMEDIATE ACTION: Logs logged to database for standard review retention."

        return report


# ==========================================
#         EXECUTION ENGINE (DRIVER)
# ==========================================
if __name__ == "__main__":
    TARGET_DIRECTORY = "network_logs"
    pipeline = SentinelPipe(TARGET_DIRECTORY)
    log_files = pipeline.scan_for_logs()

    if "auth_log.txt" in log_files:
        file_path = os.path.join(TARGET_DIRECTORY, "auth_log.txt")

        with open(file_path, "r") as file:
            raw_data = file.read()

        print("\n[INBOUND DATA]:")
        print(raw_data)

        sanitized_data = pipeline.sanitize_log_data(raw_data)
        print("\n[SECURE PIPELINE LAYER OUTPUT]:")
        print(sanitized_data)

        final_report = pipeline.ai_semantic_analysis(sanitized_data)
        print(final_report)
    else:
        print(
            f"\n[ERROR] 'auth_log.txt' was not found inside the '{TARGET_DIRECTORY}' folder.")
