from core.models import AuditResult


class BaseAudit:
    """
    Base class for all SecureAudit modules.

    This class provides common functionality shared by every audit,
    such as creating the audit result, recording findings, assigning
    risk levels, and storing evidence.

    Individual audit modules should inherit from this class instead
    of implementing these features themselves.
    """

    def __init__(self, name):
        """
        Initialize a new audit.

        Args:
            name (str): Name of the audit module.
        """

        self.result = AuditResult(
            name=name,
            status="PASS",
            risk="Low",
            details={},
            findings=[],
            recommendation=""
        )

    def add_detail(self, key, value):
        """
        Add a piece of audit evidence.

        Args:
            key (str): Detail name.
            value (str): Detail value.
        """

        self.result.details[key] = value

    def add_finding(self, finding):
        """
        Record a security finding.

        Args:
            finding (str): Finding description.
        """

        self.result.findings.append(finding)

    def set_status(self, status):
        """
        Update the audit status.

        Args:
            status (str): PASS, WARN or FAIL.
        """

        self.result.status = status

    def set_risk(self, risk):
        """
        Update the overall risk level.

        Args:
            risk (str): Low, Medium or High.
        """

        self.result.risk = risk

    def set_recommendation(self, recommendation):
        """
        Store the audit recommendation.
        """

        self.result.recommendation = recommendation

    def get_result(self):
        """
        Return the completed AuditResult object.
        """

        return self.result
