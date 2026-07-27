import pwd

from checks.base_audit import BaseAudit


class UserAudit(BaseAudit):
    """
    Audit local user accounts.
    """

    def __init__(self):
        super().__init__("User Account Audit")

    def run(self):

        try:

            users = pwd.getpwall()

            total_users = len(users)
            system_users = 0
            login_users = 0
            uid_zero = []

            for user in users:

                uid = user.pw_uid
                shell = user.pw_shell

                if uid < 1000:
                    system_users += 1
                else:
                    login_users += 1

                if uid == 0 and user.pw_name != "root":
                    uid_zero.append(user.pw_name)

            self.add_detail("Total Users", total_users)
            self.add_detail("System Users", system_users)
            self.add_detail("Login Users", login_users)

            if uid_zero:

                self.set_status("FAIL")
                self.set_risk("High")

                self.add_finding(
                    f"Additional UID 0 accounts detected: {', '.join(uid_zero)}"
                )

            else:

                self.add_detail(
                    "UID 0 Accounts",
                    "Only root"
                )

            if self.result.findings:

                self.set_recommendation(
                    "Review privileged accounts and remove unnecessary UID 0 users."
                )

            else:

                self.set_recommendation(
                    "No unauthorized privileged user accounts were detected."
                )

        except Exception as e:

            self.set_status("FAIL")
            self.set_risk("High")

            self.add_detail("Error", str(e))

            self.set_recommendation(
                "Unable to audit local user accounts."
            )

        return self.get_result()
