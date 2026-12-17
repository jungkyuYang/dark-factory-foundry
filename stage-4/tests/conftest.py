"""`pytest --base-url URL` sets BASE_URL for the black-box suites."""
import os


def pytest_addoption(parser):
    parser.addoption("--base-url", default=None,
                     help="disposable Stage 4 service, e.g. http://127.0.0.1:8304")


def pytest_configure(config):
    url = config.getoption("--base-url")
    if url:
        os.environ["BASE_URL"] = url
