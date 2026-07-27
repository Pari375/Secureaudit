from checks.ssh import check_ssh

result = check_ssh()

print("\n===== SSH Audit =====")
print(f"Status : {result.status}")
print(f"Risk   : {result.risk}")

print("\nDetails:")
for key, value in result.details.items():
    print(f"  {key}: {value}")

if result.findings:
    print("\nFindings:")
    for finding in result.findings:
        print(f"  - {finding}")

print("\nRecommendation:")
print(result.recommendation)
