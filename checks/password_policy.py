import os

from checks.base_audit import BaseAudit


class PasswordPolicyAudit(BaseAudit):
    """
    Audit Linux password policy.
    """

    def __init__(self):
        super().__init__("Password Policy Audit")

    def run(self):

        login_defs = "/etc/login.defs"

        try:

            if not os.path.exists(login_defs):

                self.set_status("FAIL")
                self.set_risk("High")

                self.add_finding(
                    "/etc/login.defs not found."
                )

                self.set_recommendation(
                    "Verify the system password configuration."
                )

                return self.get_result()

            values = {}

            with open(login_defs, "r") as file:

                for line in file:

                    line = line.strip()

                    if not line or line.startswith("#"):
                        continue

                    parts = line.split()

                    if len(parts) >= 2:
                        values[parts[0]] = parts[1]

            max_days = values.get("PASS_MAX_DAYS", "Not Set")
            min_days = values.get("PASS_MIN_DAYS", "Not Set")
            warn_age = values.get("PASS_WARN_AGE", "Not Set")

            self.add_detail("PASS_MAX_DAYS", max_days)
            self.add_detail("PASS_MIN_DAYS", min_days)
            self.add_detail("PASS_WARN_AGE", warn_age)

            try:
                if max_days != "Not Set" and int(max_days) > 90:
                    self.add_finding(
                        "Maximum password age exceeds 90 days."
                    )
                    self.set_risk("Medium")
            except ValueError:
                pass

            try:
                if min_days != "Not Set" and int(min_days) < 1:
                    self.add_finding(
                        "Minimum password age is less than 1 day."
                    )

                    if self.result.risk != "High":
                        self.set_risk("Medium")
            except ValueError:
                pass

            try:
                if warn_age != "Not Set" and int(warn_age) < 7:
                    self.add_finding(
                        "Password expiry warning period is less than 7 days."
                    )

                    if self.result.risk != "High":
                        self.set_risk("Low")
            except ValueError:
                pass

            if self.result.findings:

                self.set_recommendation(
                    "Review the password aging policy and configure secure password expiry settings."
                )

            else:

                self.set_recommendation(
                    "Password aging policy follows recommended practices."
                )

        except Exception as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail("Error", str(e))

            self.set_recommendation(
                "Unable to evaluate password policy."
            )

        return self.get_result()
