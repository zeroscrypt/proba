from proba import selftest


def report(**override):
    checks = []
    for name, rules in selftest.EXPECTED.items():
        found = [{"rule": r} for r in (rules or {"x"})]
        checks.append({"check": name, "status": "ok", "detail": "", "findings": found})
        checks[-1].update(override.get(name.replace("-", "_"), {}))
    return {"checks": checks}


def passed(data):
    return {name: ok for name, ok, _ in selftest.evaluate(data)}


def test_all_found():
    assert all(passed(report()).values())


def test_silent_or_broken_scanner_fails():
    result = passed(report(secrets={"findings": []}, deps={"status": "error"},
                           sast={"findings": [{"rule": "B602"}]}))
    assert [result[n] for n in ("secrets", "deps", "sast", "rules")] == [False, False, False, True]


def test_missing_check_fails():
    assert not any(passed({"checks": []}).values())
