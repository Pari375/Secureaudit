from core.models import AuditResult
import platform
import socket
import getpass


def check_system():
    return AuditResult(
        name="System Information",
        status="PASS",
        risk="Info",
        details={
            "Hostname": socket.gethostname(),
            "Operating System": platform.system(),
            "Kernel": platform.release(),
            "Architecture": platform.machine(),
            "Current User": getpass.getuser(),
        },
        recommendation="No action required."
    )
