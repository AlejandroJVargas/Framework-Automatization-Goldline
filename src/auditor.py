import re  # Import the Regular Expressions library to search and match patterns in text
import os # Import the OS library to handle operating system paths dynamically

# Define the list of strictly banned ports based on our Phase 1 Golden Line Policy
# Port 21: FTP, Port 23: Telnet, Port 80: HTTP, Port 445: SMB
BANNED_PORTS = ["21", "23", "80", "445"]

def load_configuration(file_path):
    """
    Reads the raw text from the firewall configuration file.
    """
    # Open the file in read-only mode ('r') using UTF-8 encoding
    with open(file_path, 'r', encoding='utf-8') as file:
        # Read all lines and return them as a list of strings
        return file.readlines()

def audit_line_by_line(config_lines):
    """
    Analyzes each line of the firewall configuration to detect Golden Line violations.
    """
    print("==================================================")
    print("    STARTING FIREWALL COMPLIANCE AUDIT SCAN       ")
    print("==================================================\n")

    # Counter variables to calculate the final Compliance Score
    total_rules_checked = 0
    total_violations_found = 0

    # Loop through each individual line of the configuration file
    for line in config_lines:
        # Clean white spaces at the beginning and end of the string
        clean_line = line.strip()

        # Rule 1: We only want to analyze lines that define an Access Control List (ACL)
        if clean_line.startswith("access-list"):
            total_rules_checked += 1
            print(f"[AUDITING RULE]: {clean_line}")

            # --- CHECK 1: Insecure/Banned Ports ---
            # Check if any of our prohibited ports are explicitly mentioned in the rule
            for port in BANNED_PORTS:
                # RegEx pattern: search for the exact port number bounded by spaces or end of line
                if re.search(rf"\beq {port}\b", clean_line):
                    print(f"  [i] CRITICAL VIOLATION: Insecure Port {port} is enabled in this rule!")
                    total_violations_found += 1

            # --- CHECK 2: Rule Hygiene (Metadata Check) ---
            # Every rule must have a 'description', an 'owner', and an 'expire' tag
            has_description = "description" in clean_line
            has_owner = "owner" in clean_line
            has_expire = "expire" in clean_line

            if not (has_description and has_owner and has_expire):
                print("  [i] HYGIENE ALERT: Rule is missing required metadata (description, owner, or expire).")
                total_violations_found += 1

            # --- CHECK 3: Overly Permissive Rules ("Any Any" Danger) ---
            # Inbound rules should NEVER allow 'any' source to 'any' destination
            if "INBOUND" in clean_line and "permit" in clean_line:
                # Look for the dangerous keyword pattern 'any any' or 'any' followed by dangerous targets
                if "any any" in clean_line:
                    print("  [!] CRITICAL ALERT: INBOUND rule is too permissive ('any any' detected)!")
                    total_violations_found += 1

            print("-" * 50)  # Visual separator for clean console logs

    # --- FINAL SCORE REPORT ---
    calculate_compliance_score(total_rules_checked, total_violations_found)

def calculate_compliance_score(total_rules, total_violations):
    """
    Calculates and displays the compliance percentage of the firewall configuration.
    """
    print("\n==================================================")
    print("                AUDIT SUMMARY REPORT              ")
    print("==================================================")
    print(f"Total Rules Audited: {total_rules}")
    print(f"Total Policy Violations Detected: {total_violations}")

    if total_rules == 0:
        score = 100
    else:
        # Formula: (Compliant Rules / Total Rules) * 100
        compliant_rules = total_rules - total_violations
        # Ensure score does not drop below 0 if violations exceed rule count due to multiple triggers
        score = max(0, (compliant_rules / total_rules) * 100)

    print(f"FINAL COMPLIANCE SCORE: {score:.2f}%")
    
    # Conditional feedback based on the security posture score
    if score == 100:
        print("STATUS: SECURE  - Full adherence to the Golden Line.")
    elif score >= 80:
        print("STATUS: WARNING  - Minor modifications required.")
    else:
        print("STATUS: CRITICAL ACTION REQUIRED  - Firewall is highly vulnerable!")
    print("==================================================")

# This block ensures the script only runs if executed directly, not when imported
if __name__ == "__main__":
    # --- DYNAMIC PATH RESOLUTION ---
    # os.path.abspath(__file__) gets the exact location of this auditor.py file.
    # os.path.dirname() extracts the folder where auditor.py lives (which is 'src').
    current_directory = os.path.dirname(os.path.abspath(__file__))
    
    # os.path.dirname() again moves one level up to the root folder of the project.
    project_root = os.path.dirname(current_directory)
    
    # Dynamic Path: Join the root folder with the 'data' directory and the filename.
    # This prevents path breaks whether you run it from the root or from inside 'src'.
    target_config = os.path.join(project_root, "data", "mock_firewall_config.txt")
    
    try:
        # Step 1: Load the configuration data using our new dynamic path
        raw_config = load_configuration(target_config)
        # Step 2: Run the automated auditing engine
        audit_line_by_line(raw_config)
    except FileNotFoundError:
        print(f"Error: The target file '{target_config}' was not found. Please check the path.")