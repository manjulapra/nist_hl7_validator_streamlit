from __future__ import annotations

import importlib.util

import pytest


@pytest.mark.skipif(importlib.util.find_spec("streamlit") is None, reason="Streamlit not installed")
def test_streamlit_app_starts_without_exception() -> None:
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file("app.py", default_timeout=30)
    app.run()
    assert not app.exception
