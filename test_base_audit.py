from checks.base_audit import BaseAudit


audit = BaseAudit("Test Audit")

audit.add_detail("OS", "Kali Linux")

audit.add_finding("Example finding")

audit.set_risk("Medium")

audit.set_recommendation("Example recommendation")

result = audit.get_result()

print(result)
