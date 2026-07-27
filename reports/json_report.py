import json
from datetime import datetime


def generate_json_report(engine, filename="output/audit_report.json"):
    """
    Generate a JSON report from the audit results.
    """

    report = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {
            "passed": engine.passed(),
            "warnings": engine.warnings(),
            "failed": engine.failed(),
            "total_audits": len(engine.results),
        },
        "audits": [],
    }

    for result in engine.results:
        report["audits"].append(
            {
                "name": result.name,
                "status": result.status,
                "risk": result.risk,
                "details": result.details,
                "findings": result.findings,
                "recommendation": result.recommendation,
            }
        )

    with open(filename, "w") as file:
        json.dump(report, file, indent=4)

    return filename
