import re  # Import the Regular Expressions library to search and match patterns in text
import os  # Import the OS library to handle operating system paths dynamically
import json  # Import JSON library to export data in a structured, standard format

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

def parse_acl_rules(config_lines):
    """
    Converts unstructured ACL text lines into structured Python dictionaries.
    This allows us to perform complex logical comparisons between rules.
    """
    structured_rules = []
    
    # RegEx pattern to extract key components of a Cisco extended ACL rule
    # It captures: action, protocol, source, destination, and port
    acl_pattern = re.compile(
        r"access-list\s+(?P<acl_name>\S+)\s+line\s+(?P<line_num>\d+)\s+extended\s+"
        r"(?P<action>permit|deny)\s+(?P<protocol>\S+)\s+(?P<source>\S+)\s+"
        r"(?P<destination>\S+)(?:\s+eq\s+(?P<port>\d+))?"
    )

    for line in config_lines:
        clean_line = line.strip()
        match = acl_pattern.search(clean_line)
        
        # If the line matches our firewall rule structure, extract the data
        if match:
            rule_data = match.groupdict()
            # If no specific port is defined (e.g., 'permit ip any any'), default to "any"
            if not rule_data["port"]:
                rule_data["port"] = "any"
            
            # Store the original line text for logging and debugging purposes
            rule_data["original_text"] = clean_line
            # Append the structured dictionary to our list of rules
            structured_rules.append(rule_data)
            
    return structured_rules

def detect_shadow_rules(structured_rules):
    """
    ALGORITHM: Detects if a rule placed higher in the ACL (top) completely 
    shadows or overrides a rule placed lower (bottom), making it useless.
    """
    print("\n==================================================")
    print("        RUNNING SHADOW RULE DETECTION ENGINE      ")
    print("==================================================\n")
    
    shadow_violations_count = 0

    # Loop through every rule in the ACL to compare it with subsequent rules
    for i in range(len(structured_rules)):
        top_rule = structured_rules[i]

        # Compare the 'top_rule' with every rule located below it ('bottom_rule')
        for j in range(i + 1, len(structured_rules)):
            bottom_rule = structured_rules[j]

            # Rule logic check only applies if both rules belong to the same ACL directional group (e.g., OUTBOUND)
            if top_rule["acl_name"] != bottom_rule["acl_name"]:
                continue

            # --- CONDITION 1: Global Permit Shadowing ---
            # If a top rule permits ALL traffic ('any any' for 'ip' or 'tcp/udp'),
            # any rule below it attempting to permit or deny specific ports is completely hidden.
            if top_rule["action"] == "permit" and top_rule["source"] == "any" and top_rule["destination"] == "any":
                if top_rule["protocol"] == "ip" or top_rule["protocol"] == bottom_rule["protocol"]:
                    print(f" LOGICAL ERROR (SHADOW RULE DETECTED):")
                    print(f"  -> Top Rule (Line {top_rule['line_num']}): {top_rule['original_text']}")
                    print(f"  -> Shadowed Rule (Line {bottom_rule['line_num']}): {bottom_rule['original_text']}")
                    print(f"   Reason: Line {top_rule['line_num']} catches all traffic first. Line {bottom_rule['line_num']} will never execute!\n")
                    shadow_violations_count += 1
                    break # Stop checking this bottom rule to avoid duplicate alerts

    return shadow_violations_count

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
                    print(f"  [!] CRITICAL VIOLATION: Insecure Port {port} is enabled in this rule!")
                    total_violations_found += 1

            # --- CHECK 2: Rule Hygiene (Metadata Check) ---
            # Every rule must have a 'description', an 'owner', and an 'expire' tag
            has_description = "description" in clean_line
            has_owner = "owner" in clean_line
            has_expire = "expire" in clean_line

            if not (has_description and has_owner and has_expire):
                print("  [!] HYGIENE ALERT: Rule is missing required metadata (description, owner, or expire).")
                total_violations_found += 1

            # --- CHECK 3: Overly Permissive Rules ("Any Any" Danger) ---
            # Inbound rules should NEVER allow 'any' source to 'any' destination
            if "INBOUND" in clean_line and "permit" in clean_line:
                # Look for the dangerous keyword pattern 'any any' or 'any' followed by dangerous targets
                if "any any" in clean_line:
                    print("  [i] CRITICAL ALERT: INBOUND rule is too permissive ('any any' detected)!")
                    total_violations_found += 1

            print("-" * 50)  # Visual separator for clean console logs

    # Return the metrics so they can be combined with the shadow rule results
    return total_rules_checked, total_violations_found

def calculate_compliance_score(total_rules, static_violations, shadow_violations, project_root):
    """
    Calculates and displays the compliance percentage of the firewall configuration.
    """
    total_violations = static_violations + shadow_violations
    print("\n==================================================")
    print("                AUDIT SUMMARY REPORT              ")
    print("==================================================")
    print(f"Total Rules Audited: {total_rules}")
    print(f"Static Policy Violations: {static_violations}")
    print(f"Logical Shadow Violations: {shadow_violations}")

    if total_rules == 0:
        score = 100
    else:
        # Formula: (Compliant Rules / Total Rules) * 100
        compliant_rules = total_rules - total_violations
        # Ensure score does not drop below 0 if violations exceed rule count due to multiple triggers
        score = max(0, (compliant_rules / total_rules) * 100)

    print(f"FINAL COMPLIANCE SCORE: {score:.2f}%")
    
    # Determine the status string based on the score
    if score == 100:
        status = "SECURE"
    elif score >= 80:
        status = "WARNING"
    else:
        status = "CRITICAL"
    print(f"STATUS: {status}")
    print("==================================================")

    # --- STRUCTURED DATA EXPORT ---
    # Create a dictionary containing all the summary metrics of the audit
    report_data = {
        "total_rules_audited": total_rules,
        "static_violations_found": static_violations,
        "shadow_violations_found": shadow_violations,
        "total_violations": total_violations,
        "compliance_score": round(score, 2),
        "status": status
    }

    # Define the directory where reports will be saved
    reports_dir = os.path.join(project_root, "reports")
    
    # Check if the 'reports' folder exists; if not, create it automatically
    if not os.path.exists(reports_dir):
        os.makedirs(reports_dir)

    # Define the target file path for our JSON output
    report_file_path = os.path.join(reports_dir, "audit_report.json")

    # Open the file in write mode ('w') and dump the dictionary as a clean, formatted JSON
    with open(report_file_path, 'w', encoding='utf-8') as json_file:
        # json.dump converts our dictionary to a string; indent=4 makes it readable (pretty print)
        json.dump(report_data, json_file, indent=4)
    
    print(f"\n[+] Professional JSON Report successfully exported to: {report_file_path}")

# This block ensures the script only runs if executed directly, not when imported
if __name__ == "__main__":
    # --- DYNAMIC PATH RESOLUTION ---
    current_directory = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(current_directory)
    target_config = os.path.join(project_root, "data", "mock_firewall_config.txt")
    
    try:
        # Step 1: Load the configuration data using our new dynamic path
        raw_config = load_configuration(target_config)
        
        # Step 2: Run the automated static auditing engine (Phase 2)
        rules_count, static_errors = audit_line_by_line(raw_config)
        
        # Step 3: Run the logical shadow rule engine (Phase 3)
        structured_acl = parse_acl_rules(raw_config)
        shadow_errors = detect_shadow_rules(structured_acl)
        
        # Step 4: Calculate final score passing all gathered data and the project root path
        calculate_compliance_score(rules_count, static_errors, shadow_errors, project_root)
        
    except FileNotFoundError:
        print(f"Error: The target file '{target_config}' was not found. Please check the path.")