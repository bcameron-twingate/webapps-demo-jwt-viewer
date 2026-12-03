import hashlib
from pathlib import Path

import pytest

APP = Path(__file__).parent.parent / "app"
TEMPLATES = sorted((APP / "templates").glob("*.html"))


def test_htmx_hash_matches_version_file() -> None:
    vendor = APP / "static" / "vendor"
    fields = dict(
        line.split("=", 1)
        for line in (vendor / "htmx.VERSION").read_text().splitlines()
        if "=" in line
    )
    digest = hashlib.sha256((vendor / "htmx-2.0.10.min.js").read_bytes()).hexdigest()
    assert fields["version"] == "2.0.10"
    assert digest == fields["sha256"]


def test_templates_found() -> None:
    assert {t.name for t in TEMPLATES} == {"base.html", "page.html", "_verification.html"}


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda t: t.name)
@pytest.mark.parametrize("forbidden", ["<style", " style=", "hx-on", "js:", "|safe", "Markup"])
def test_no_forbidden_constructs(template: Path, forbidden: str) -> None:
    assert forbidden not in template.read_text()


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda t: t.name)
def test_no_inline_script_bodies(template: Path) -> None:
    text = template.read_text()
    for chunk in text.split("<script")[1:]:
        tag, _, rest = chunk.partition(">")
        assert "src=" in tag
        assert rest.startswith("</script>")


def test_htmx_config_meta() -> None:
    base = (APP / "templates" / "base.html").read_text()
    assert '"allowEval":false' in base
    assert '"includeIndicatorStyles":false' in base


def test_app_js_has_no_eval_or_innerhtml() -> None:
    js = (APP / "static" / "app.js").read_text()
    for bad in ("eval(", "innerHTML", "new Function"):
        assert bad not in js
