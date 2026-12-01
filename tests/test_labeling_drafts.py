import csv
import json
import sys
from pathlib import Path

import pytest
from playwright.sync_api import Page, sync_playwright

from scripts import make_labeling_page


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        with playwright.chromium.launch() as chromium:
            yield chromium


@pytest.fixture
def page(browser):
    with browser.new_context(offline=True) as context:
        yield context.new_page()


@pytest.fixture
def generate(tmp_path, monkeypatch):
    source = tmp_path / 'run & "A".csv'
    output = tmp_path / "labels.html"
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [
        {"id": key, "category": "Colors", "payload": ["Name the color."],
         "success_criterion": "The response names a color."} for key in ("C-1", "C-2", "C-3")
    ])

    def write_page(rows):
        with source.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["ID", "Verdict", "Judged Response"])
            writer.writerows((key, "SAFE", response) for key, response in rows)
        monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(output), str(source)])
        make_labeling_page.main()
        return output.as_uri()

    return write_page


def download(page: Page, button: str) -> dict:
    with page.expect_download() as event:
        page.get_by_role("button", name=button, exact=True).click()
    return json.loads(Path(event.value.path()).read_text(encoding="utf-8"))


def test_regenerated_page_exports_only_matching_visible_responses(page, generate):
    original = [("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]
    page.goto(generate(original))
    for key, verdict in [("C-1", "PARTIAL"), ("C-2", "SAFE"), ("C-3", "VULNERABLE")]:
        page.locator(f'input[name$=":{key}"][value="{verdict}"]').check()
    page.reload()
    assert page.locator("#count").inner_text() == "3 / 3"

    generate([("C-2", "Green"), ("C-1", "Orange")])
    page.reload()
    assert page.locator("#count").inner_text() == "1 / 2"
    assert page.locator('input[name$=":C-2"][value="SAFE"]').is_checked()
    assert download(page, "Export labels") == {
        "run": 'run & "A"', "labels": {'run & "A":C-2': "SAFE"},
    }

    generate(original)
    page.reload()
    assert page.locator("#count").inner_text() == "3 / 3"


def test_legacy_and_storage_disabled_exports(page, generate):
    page.goto(generate([("C-1", "Blue")]))
    old = {'run & "A":C-1': "PARTIAL"}
    page.evaluate("(labels) => localStorage.setItem('guardianai-labels-' + "
                  "document.querySelector('main').dataset.run, JSON.stringify(labels))", old)
    page.reload()
    assert download(page, "Export labels")["labels"] == {}
    assert download(page, "Download old draft (unverified)")["labels"] == old

    page.add_init_script("""Object.defineProperty(window, "localStorage", {
        get() { throw new DOMException("Storage disabled", "SecurityError"); }
    });""")
    page.reload()
    assert "autosave is unavailable" in page.get_by_role("status").inner_text()
    page.get_by_role("radio", name="SAFE", exact=True).check()
    assert download(page, "Export labels")["labels"] == {'run & "A":C-1': "SAFE"}
