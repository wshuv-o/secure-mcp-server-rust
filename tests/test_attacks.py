from secure_mcp.attacks import report, run


def test_every_attack_is_stopped():
    results = run()
    failed = [r for r in results if not r["stopped"]]
    assert not failed, report(failed)
    assert len(results) >= 35
