import os
from tempfile import TemporaryDirectory

test_runtime = TemporaryDirectory(prefix="cyberhunt-test-")
os.environ["CYBERHUNT_DATA"] = test_runtime.name
os.environ.pop("DATABASE_URL", None)


def pytest_sessionfinish():
    from backend.storage import engine
    engine.dispose()
    test_runtime.cleanup()
