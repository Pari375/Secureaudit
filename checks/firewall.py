import subprocess
from core.models import AuditResult


def check_firewall():
    """
    Audit the system's UFW firewall configuration.

    This function:
    - Checks whether UFW is active.
    - Extracts firewall configuration details.
    - Detects insecure Telnet rules.
    - Returns an AuditResult object.
    """

    # Create a default audit result.
    # The status will be updated if the firewall is configured correctly.
    result = AuditResult(
        name="Firewall Audit",
        status="FAIL",
        risk="High",
        details={},
        findings=[],
        recommendation=""
    )

    try:
        # Execute the UFW command and capture its output.
        output = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True,
            text=True,
            check=True
        ).stdout

        # --------------------------------------------------------
        # Check whether the firewall is active.
        # --------------------------------------------------------
        if "Status: active" in output:
            result.status = "PASS"
            result.risk = "Low"

        # Store the firewall software being used.
        result.details["Firewall"] = "UFW"

        # --------------------------------------------------------
        # Parse useful configuration details.
        # --------------------------------------------------------
        for line in output.splitlines():

            line = line.strip()

            # Firewall status
            if line.startswith("Status:"):
                result.details["Status"] = (
                    line.replace("Status:", "").strip().title()
                )

            # Logging status
            elif line.startswith("Logging:"):
                result.details["Logging"] = (
                    line.replace("Logging:", "").strip().title()
                )

            # Default firewall policies
            elif line.startswith("Default:"):

                policy = line.replace("Default:", "").strip()

                policies = [p.strip() for p in policy.split(",")]

                for p in policies:

                    if "incoming" in p:
                        result.details["Incoming Policy"] = (
                            p.split()[0].title()
                        )

                    elif "outgoing" in p:
                        result.details["Outgoing Policy"] = (
                            p.split()[0].title()
                        )

                    elif "routed" in p:
                        result.details["Routed Policy"] = (
                            p.split()[0].title()
                        )

        # --------------------------------------------------------
        # Detect insecure Telnet firewall rule.
        # --------------------------------------------------------
        if "23/tcp" in output:

            result.findings.append(
                "Telnet (TCP/23) is allowed. "
                "Telnet transmits data in plaintext and should "
                "normally be disabled."
            )

            # Lower the audit rating because an insecure rule exists.
            result.risk = "Medium"

        # --------------------------------------------------------
        # Final recommendation.
        # --------------------------------------------------------
        result.recommendation = (
            "Keep UFW enabled, review firewall rules regularly, "
            "and disable Telnet unless it is explicitly required."
        )

    # UFW command failed.
    except subprocess.CalledProcessError as e:

        result.details["Error"] = e.stderr.strip() or e.stdout.strip()

        result.recommendation = (
            "Run SecureAudit with administrator (sudo) privileges."
        )

    # UFW is not installed.
    except FileNotFoundError:

        result.details["Error"] = "UFW is not installed."

        result.recommendation = (
            "Install UFW before running the firewall audit."
        )

    # Any unexpected error.
    except Exception as e:

        result.details["Error"] = str(e)

        result.recommendation = (
            "Unexpected error occurred during the firewall audit."
        )

    return result
