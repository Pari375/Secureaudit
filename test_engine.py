from core.engine import AuditEngine

engine = AuditEngine()

engine.add_result({
    "name": "System",
    "status": "PASS",
    "risk": "Info"
})

engine.add_result({
    "name": "Firewall",
    "status": "PASS",
    "risk": "Medium"
})

print("Passed :", engine.passed())
print("Warnings :", engine.warnings())
print("Failed :", engine.failed())
