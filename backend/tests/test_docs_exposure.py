"""SEC-01: the interactive API docs and the schema are off unless TWINSIGHT_EXPOSE_DOCS=true.

The app reads the setting when it is built, so each case rebuilds app.main with the setting chosen and the fixture
rebuilds it once more afterwards with the setting removed, then puts the original app object back."""
import importlib

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.core.config import get_settings

DOC_PATHS = ("/docs", "/redoc", "/openapi.json")
# conftest's client holds the app object imported at start-up; tests that look up app.main.app later (e.g. to
# override the AI factory) must get that same object, not a rebuilt one, or their overrides never reach the client.
ORIGINAL_APP = main.app


@pytest.fixture
def build_app(monkeypatch):
    def build(expose: str | None):
        if expose is None:
            monkeypatch.delenv("TWINSIGHT_EXPOSE_DOCS", raising=False)
        else:
            monkeypatch.setenv("TWINSIGHT_EXPOSE_DOCS", expose)
        get_settings.cache_clear()
        return importlib.reload(main).app

    yield build
    monkeypatch.delenv("TWINSIGHT_EXPOSE_DOCS", raising=False)
    get_settings.cache_clear()
    importlib.reload(main)
    # restore the original object; a plain assignment, because monkeypatch.setattr here would be undone after
    # this teardown and leave the rebuilt app in place
    main.app = ORIGINAL_APP


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_are_off_by_default(build_app, path):
    assert TestClient(build_app(None)).get(path).status_code == 404


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_stay_off_when_the_setting_is_false(build_app, path):
    assert TestClient(build_app("false")).get(path).status_code == 404


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_are_served_when_the_setting_is_true(build_app, path):
    assert TestClient(build_app("true")).get(path).status_code == 200
