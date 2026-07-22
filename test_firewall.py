from checks.firewall import check_firewall

result = check_firewall()

print("\n=== Firewall Audit ===")
print(f"Name: {result.name}")
print(f"Status: {result.status}")
print(f"Risk: {result.risk}")

print("\nDetails:")
for key, value in result.details.items():
    print(f"- {key}: {value}")

print("\nFindings:")
if result.findings:
    for finding in result.findings:
        print(f"• {finding}")
else:
    print("None")

print("\nRecommendation:")
print(result.recommendation)
