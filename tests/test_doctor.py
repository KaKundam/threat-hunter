from src.doctor import check_env, check_packages, check_python


def test_python_version_check():
    assert check_python((3, 12, 1))[1] is True
    assert check_python((3, 9, 0))[1] is False


def test_missing_required_package_fails_but_optional_does_not():
    def importer(name):
        if name in ("sigma", "evtx"):
            raise ImportError(name)
    results = {name: (ok, detail) for name, ok, detail in check_packages(importer)}
    assert results["package pysigma"] == (False, "missing: pip install pysigma")
    assert results["package evtx (needed only to read .evtx files directly)"][0] is True
    assert results["package neo4j"][0] is True


def test_env_check_hides_secrets_and_flags_placeholders():
    env = {"NEO4J_URI": "bolt://localhost:7687", "NEO4J_USER": "neo4j",
           "NEO4J_PASSWORD": "s3cret-value", "GEMINI_API_KEY": "your-gemini-api-key"}
    results = {name: (ok, detail) for name, ok, detail in check_env(env)}
    assert results[".env NEO4J_PASSWORD"] == (True, "set (hidden)")
    assert results[".env GEMINI_API_KEY"][0] is False
    assert results[".env NEO4J_URI"] == (True, "bolt://localhost:7687")
    assert all("s3cret" not in detail for _, detail in results.values())


def test_env_check_reports_unset_values():
    results = {name: ok for name, ok, _ in check_env({})}
    assert not any(ok for name, ok in results.items() if name.startswith(".env"))
