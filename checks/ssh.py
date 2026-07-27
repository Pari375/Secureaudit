import subprocess

from checks.base_audit import BaseAudit


def get_ssh_config():
    """
    Read important SSH configuration values from sshd_config.
    """

    config = {
        "PermitRootLogin": "Not Set",
        "PasswordAuthentication": "Not Set",
        "PubkeyAuthentication": "Not Set",
        "Port": "22"
    }

    try:
        with open("/etc/ssh/sshd_config", "r") as file:

            for line in file:

                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                parts = line.split()

                if len(parts) < 2:
                    continue

                key = parts[0]
                value = parts[1]

                if key in config:
                    config[key] = value

    except FileNotFoundError:
        config["Error"] = "sshd_config file not found."

    return config


class SSHAudit(BaseAudit):
    """
    Audit the OpenSSH server configuration.
    """

    def __init__(self):
        super().__init__("SSH Audit")

    def run(self):

        try:

            service_status = subprocess.run(
                ["systemctl", "is-active", "ssh"],
                capture_output=True,
                text=True
            ).stdout.strip()

            self.add_detail(
                "Service Status",
                service_status.title()
            )

            if service_status != "active":
                self.set_status("FAIL")
                self.set_risk("Medium")

                self.add_finding(
                    "SSH service is not running."
                )

            startup = subprocess.run(
                ["systemctl", "is-enabled", "ssh"],
                capture_output=True,
                text=True
            ).stdout.strip()

            self.add_detail(
                "Startup",
                startup.title()
            )

            if startup != "enabled":
                self.add_finding(
                    "SSH service is not enabled at system startup."
                )

            config = get_ssh_config()

            self.add_detail("SSH Port", config["Port"])
            self.add_detail(
                "Permit Root Login",
                config["PermitRootLogin"]
            )
            self.add_detail(
                "Password Authentication",
                config["PasswordAuthentication"]
            )
            self.add_detail(
                "Public Key Authentication",
                config["PubkeyAuthentication"]
            )

            if config["PermitRootLogin"].lower() == "yes":
                self.add_finding(
                    "Root login over SSH is enabled."
                )
                self.set_risk("High")

            if config["PasswordAuthentication"].lower() == "yes":
                self.add_finding(
                    "Password authentication is enabled."
                )

                if self.result.risk != "High":
                    self.set_risk("Medium")

            if config["PubkeyAuthentication"].lower() == "no":
                self.add_finding(
                    "Public key authentication is disabled."
                )

                if self.result.risk != "High":
                    self.set_risk("Medium")

            if self.result.findings:
                self.set_recommendation(
                    "Review the SSH configuration, disable password authentication where possible, restrict root login, and enable SSH at startup if remote administration is required."
                )
            else:
                self.set_recommendation(
                    "SSH configuration follows recommended security practices."
                )

        except Exception as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail("Error", str(e))

            self.set_recommendation(
                "Unexpected error occurred during the SSH audit."
            )

        return self.get_result()
