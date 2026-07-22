import subprocess


def check_firewall():
    """
    Checks the status of the UFW firewall and identifies
    potentially insecure firewall rules.
    """

    result = {
        "name": "Firewall Audit",
        "status": "FAIL",
        "risk": "High",
        "details": {},
        "findings": [],
        "recommendation": ""
    }

    try:
        output = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True,
            text=True,
            check=True
        ).stdout

        # Firewall active?
        if "Status: active" in output:
            result["status"] = "PASS"
            result["risk"] = "Low"

        # Default policies
        if "Default:" in output:
            default_line = next(
                line for line in output.splitlines()
                if "Default:" in line
            )
            result["details"]["Default Policy"] = default_line

        # Entire firewall output
        result["details"]["Rules"] = output

        # Telnet detection
        if "23/tcp" in output:
            result["findings"].append(
                "Telnet (TCP/23) is allowed. Telnet is insecure and should normally be disabled."
            )

        if result["findings"]:
            result["risk"] = "Medium"

        result["recommendation"] = (
            "Keep UFW enabled and remove unnecessary firewall rules."
        )

    except Exception as e:
        result["details"]["Error"] = str(e)
        result["recommendation"] = (
            "Install and configure UFW."
        )

    return result
