from datetime import datetime


def generate_html_report(engine, filename="output/audit_report.html"):
    """
    Generate a simple HTML audit report.
    """

    html = f"""
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>SecureAudit Report</title>

<style>

body {{
    font-family: Arial, sans-serif;
    margin:40px;
    background:#f4f4f4;
}}

h1 {{
    color:#1f4e79;
}}

table {{
    width:100%;
    border-collapse:collapse;
    margin-bottom:30px;
}}

th,td {{
    border:1px solid #ccc;
    padding:10px;
    text-align:left;
}}

th {{
    background:#1f4e79;
    color:white;
}}

.pass {{
    color:green;
    font-weight:bold;
}}

.fail {{
    color:red;
    font-weight:bold;
}}

.warn {{
    color:orange;
    font-weight:bold;
}}

</style>

</head>

<body>

<h1>SecureAudit Report</h1>

<p><strong>Generated:</strong> {datetime.now()}</p>

<h2>Summary</h2>

<ul>
<li>Passed: {engine.passed()}</li>
<li>Warnings: {engine.warnings()}</li>
<li>Failed: {engine.failed()}</li>
<li>Total Audits: {len(engine.results)}</li>
</ul>

"""

    for result in engine.results:

        html += f"""
<h2>{result.name}</h2>

<table>

<tr><th>Status</th><td>{result.status}</td></tr>
<tr><th>Risk</th><td>{result.risk}</td></tr>

"""

        for key, value in result.details.items():

            html += f"<tr><th>{key}</th><td>{value}</td></tr>"

        html += "</table>"

        html += "<h3>Findings</h3><ul>"

        if result.findings:
            for finding in result.findings:
                html += f"<li>{finding}</li>"
        else:
            html += "<li>No findings.</li>"

        html += "</ul>"

        html += f"""
<p><strong>Recommendation:</strong>
{result.recommendation}
</p>

<hr>
"""

    html += """
</body>
</html>
"""

    with open(filename, "w") as file:
        file.write(html)

    return filename
