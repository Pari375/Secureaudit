"""
Audit Registry

This module stores every audit available in SecureAudit.

To add a new audit, simply import it and include it in
the AUDITS list.
"""

from checks.system import SystemAudit
from checks.firewall import FirewallAudit
from checks.ssh import SSHAudit
from checks.password_policy import PasswordPolicyAudit
from checks.users import UserAudit
from checks.permissions import PermissionsAudit

# Additional audits will be added here.
AUDITS = [
    SystemAudit,
    FirewallAudit,
    SSHAudit,
    PasswordPolicyAudit,
    UserAudit,
    PermissionsAudit,
]
