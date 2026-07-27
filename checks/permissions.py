import os

from checks.base_audit import BaseAudit


class PermissionsAudit(BaseAudit):
    """
    Audit permissions of critical system files.
    """

    def __init__(self):
        super().__init__("File Permissions Audit")

    def run(self):

        critical_files = [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow"
        ]

        try:

            for path in critical_files:

                if not os.path.exists(path):

                    self.add_finding(
                        f"{path} does not exist."
                    )

                    self.set_status("FAIL")
                    self.set_risk("High")
                    continue

                mode = oct(os.stat(path).st_mode & 0o777)

                self.add_detail(path, mode)

                # /etc/shadow should not be world-readable.
                if path == "/etc/shadow" and mode != "0o640":

                    self.add_finding(
                        f"{path} permissions are {mode}. Expected 0o640."
                    )

                    self.set_status("FAIL")
                    self.set_risk("High")

                # /etc/passwd should normally be 644.
                if path == "/etc/passwd" and mode != "0o644":

                    self.add_finding(
                        f"{path} permissions are {mode}. Expected 0o644."
                    )

                    if self.result.risk != "High":
                        self.set_risk("Medium")

            if self.result.findings:

                self.set_recommendation(
                    "Review file permissions on critical authentication files."
                )

            else:

                self.set_recommendation(
                    "Critical system file permissions are correctly configured."
                )

        except Exception as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail("Error", str(e))

            self.set_recommendation(
                "Unable to audit critical file permissions."
            )

        return self.get_result()
