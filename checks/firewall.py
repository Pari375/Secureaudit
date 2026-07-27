import subprocess
from checks.base_audit import BaseAudit


class FirewallAudit(BaseAudit):
    """
    Audit the system's UFW firewall configuration.

    This audit checks:
    - Whether UFW is installed.
    - Whether the firewall is active.
    - Default firewall policies.
    - Logging status.
    - Presence of insecure Telnet rules.
    """

    def __init__(self):
        super().__init__("Firewall Audit")

    def run(self):
        """
        Execute the firewall audit and return an AuditResult.
        """

        try:

            # ----------------------------------------------------
            # Execute the UFW command.
            # ----------------------------------------------------
            output = subprocess.run(
                ["ufw", "status", "verbose"],
                capture_output=True,
                text=True,
                check=True
            ).stdout

            self.add_detail("Firewall", "UFW")

            # ----------------------------------------------------
            # Parse firewall configuration.
            # ----------------------------------------------------
            for line in output.splitlines():

                line = line.strip()

                # Firewall status
                if line.startswith("Status:"):

                    status = line.replace("Status:", "").strip()

                    self.add_detail("Status", status.title())

                    if status.lower() == "active":
                        self.set_status("PASS")
                        self.set_risk("Low")
                    else:
                        self.set_status("FAIL")
                        self.set_risk("High")

                # Logging configuration
                elif line.startswith("Logging:"):

                    logging = line.replace(
                        "Logging:",
                        ""
                    ).strip()

                    self.add_detail(
                        "Logging",
                        logging.title()
                    )

                # Default firewall policies
                elif line.startswith("Default:"):

                    policy = line.replace(
                        "Default:",
                        ""
                    ).strip()

                    policies = [
                        p.strip()
                        for p in policy.split(",")
                    ]

                    for p in policies:

                        if "incoming" in p:

                            self.add_detail(
                                "Incoming Policy",
                                p.split()[0].title()
                            )

                        elif "outgoing" in p:

                            self.add_detail(
                                "Outgoing Policy",
                                p.split()[0].title()
                            )

                        elif "routed" in p:

                            self.add_detail(
                                "Routed Policy",
                                p.split()[0].title()
                            )

            # ----------------------------------------------------
            # Detect insecure Telnet rule.
            # ----------------------------------------------------
            if "23/tcp" in output:

                self.add_finding(
                    "Telnet (TCP/23) is allowed."
                )

                if self.result.risk != "High":
                    self.set_risk("Medium")

            # ----------------------------------------------------
            # Recommendation
            # ----------------------------------------------------
            self.set_recommendation(
                "Keep UFW enabled, review firewall rules "
                "regularly, and remove unnecessary services."
            )

        except subprocess.CalledProcessError as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail(
                "Error",
                e.stderr.strip() or e.stdout.strip()
            )

            self.set_recommendation(
                "Run SecureAudit with administrator privileges."
            )

        except FileNotFoundError:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail(
                "Error",
                "UFW is not installed."
            )

            self.set_recommendation(
                "Install UFW before running the firewall audit."
            )

        except Exception as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail("Error", str(e))

            self.set_recommendation(
                "Unexpected error occurred during the firewall audit."
            )

        return self.get_result()
