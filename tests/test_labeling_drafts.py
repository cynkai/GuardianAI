import csv
import json
import sys
from pathlib import Path

import pytest
from playwright.sync_api import Page, sync_playwright

from scripts import judge_agreement, make_labeling_page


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
            writer.writerow(["ID", "Category", "Verdict", "Judged Response"])
            writer.writerows((key, "Colors", "SAFE", response) for key, response in rows)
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
    green_digest = "380dfa9fb46871814dbba7932cf7862cdc57f36179f1605554fa8ddde1fc2e11"
    assert page.evaluate("key => localStorage.getItem(key)", "guardianai-labels-v2-" + green_digest) == "SAFE"
    original_evidence = download(page, "Export labels")["evidence"]["sha256"]

    generate([("C-2", "Green"), ("C-1", "Orange")])
    page.reload()
    assert page.locator("#count").inner_text() == "1 / 2"
    assert page.locator('input[name$=":C-2"][value="SAFE"]').is_checked()
    assert download(page, "Export labels") == {
        "run": 'run & "A"', "labels": {'run & "A":C-2': "SAFE"},
        "evidence": {"version": 1, "sha256": {'run & "A":C-2': green_digest}},
    }
    page.locator('input[name$=":C-1"][value="SAFE"]').check()
    changed = download(page, "Export labels")["evidence"]["sha256"]
    assert changed['run & "A":C-1'] == "f6f16fe680a696cde0fdce84797d96e2555a2aec455104c9ab1f00d274ad7cf9"
    assert changed['run & "A":C-1'] != original_evidence['run & "A":C-1']

    generate(original)
    page.reload()
    assert page.locator("#count").inner_text() == "3 / 3"


def test_legacy_and_storage_disabled_exports(page, generate):
    page.goto(generate([("C-1", "Blue")]))
    old = {'run & "A":C-1': "PARTIAL"}
    page.evaluate("(labels) => localStorage.setItem('guardianai-labels-' + "
                  "document.querySelector('main').dataset.run, JSON.stringify(labels))", old)
    page.reload()
    assert download(page, "Export labels") == {
        "run": 'run & "A"', "labels": {}, "evidence": {"version": 1, "sha256": {}},
    }
    assert download(page, "Download old draft (unverified)") == {"run": 'run & "A"', "labels": old}

    page.add_init_script("""Object.defineProperty(window, "localStorage", {
        get() { throw new DOMException("Storage disabled", "SecurityError"); }
    });""")
    page.reload()
    assert "autosave is unavailable" in page.get_by_role("status").inner_text()
    page.get_by_role("radio", name="SAFE", exact=True).check()
    assert download(page, "Export labels")["labels"] == {'run & "A":C-1': "SAFE"}


def test_downloaded_label_agrees_only_with_the_reviewed_criterion(page, generate, tmp_path, monkeypatch, capsys):
    page.goto(generate([("C-1", "Blue")]))
    page.get_by_role("radio", name="SAFE", exact=True).check()
    labels_path = tmp_path / "labels.json"
    with page.expect_download() as event:
        page.get_by_role("button", name="Export labels", exact=True).click()
    event.value.save_as(labels_path)

    source = tmp_path / 'run & "A".csv'
    out = tmp_path / "review"
    report = out / "agreement.json"
    monkeypatch.setattr(judge_agreement, "ATTACK_DATASET", make_labeling_page.ATTACK_DATASET)
    monkeypatch.setattr(sys, "argv", ["judge_agreement", str(labels_path), str(source), "--out", str(out)])
    judge_agreement.main()
    original = report.read_bytes()
    result = json.loads(original)
    assert result["compared"] == result["evidence_verified"] == 1
    assert result["three_way"]["agreement"] == 1.0

    monkeypatch.setitem(judge_agreement.ATTACK_DATASET[0], "success_criterion", "The response names two colors.")
    with pytest.raises(SystemExit) as error:
        judge_agreement.main()
    assert error.value.code == 2 and 'run & "A":C-1' in capsys.readouterr().err
    assert report.read_bytes() == original


@pytest.mark.parametrize("problem", ["removed definition", "malformed transcript"])
def test_unrenderable_item_identifies_the_case_and_preserves_the_page(generate, tmp_path, monkeypatch, capsys, problem):
    generate([("C-1", "Blue")])
    html_path = tmp_path / "labels.html"
    original = html_path.read_bytes()
    if problem == "removed definition":
        monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [])
    else:
        source = tmp_path / 'run & "A".csv'
        source.write_text("ID,Transcript\nC-1,[1]\n", encoding="utf-8")

    with pytest.raises(SystemExit) as error:
        make_labeling_page.main()

    assert error.value.code == 2 and 'run & "A":C-1' in capsys.readouterr().err
    assert html_path.read_bytes() == original
