import getpass
import platform
import socket

from checks.base_audit import BaseAudit


class SystemAudit(BaseAudit):
    """
    Audit basic system information.

    This module gathers general system information that is useful
    for identifying the audited host.
    """

    def __init__(self):
        super().__init__("System Information")

    def run(self):
        """
        Execute the system audit.
        """

        self.add_detail(
            "Hostname",
            socket.gethostname()
        )

        self.add_detail(
            "Operating System",
            platform.system()
        )

        self.add_detail(
            "Kernel",
            platform.release()
        )

        self.add_detail(
            "Architecture",
            platform.machine()
        )

        self.add_detail(
            "Current User",
            getpass.getuser()
        )

        self.set_recommendation(
            "No action required."
        )

        return self.get_result()
