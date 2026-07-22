import subprocess


def check_firewall():
    try:
        result = subprocess.run(
            ["sudo", "ufw", "status", "verbose"],
            capture_output=True,
            text=True
        )

        output = result.stdout

        status = "FAIL"
        risk = "High"

        if "Status: active" in output:
            status = "PASS"
            risk = "Low"

        findings = []

        if "23/tcp" in output:
            findings.append("Telnet port (23) is allowed. Consider disabling it unless required.")

        return {
            "check": "Firewall Configuration",
            "status": status,
            "risk": risk,
            "details": output,
            "findings": findings,
            "recommendation": (
                "Firewall is active. Review firewall rules regularly and remove unnecessary services."
            ),
            "frameworks": [
                "CIS Linux",
                "ISO 27001",
                "NIST CSF"
            ]
        }

    except Exception as e:
        return {
            "check": "Firewall Configuration",
            "status": "ERROR",
            "risk": "Unknown",
            "details": str(e),
            "findings": [],
            "recommendation": "Unable to check firewall."
        }
