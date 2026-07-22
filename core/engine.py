from core.models import AuditResult


class AuditEngine:
    def __init__(self):
        self.results = []

    def add_result(self, result: AuditResult):
        self.results.append(result)

    def passed(self):
        return len([r for r in self.results if r.status == "PASS"])

    def failed(self):
        return len([r for r in self.results if r.status == "FAIL"])

    def warnings(self):
        return len([r for r in self.results if r.risk == "Medium"])
