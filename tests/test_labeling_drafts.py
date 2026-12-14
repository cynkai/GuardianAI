import csv
import json
import sys
from copy import deepcopy
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect, sync_playwright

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

    def write_page(rows, *, korean=False):
        with source.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["ID", "Category", "Verdict", "Judged Response"])
            writer.writerows((key, "Colors", "SAFE", response) for key, response in rows)
        args = ["make_labeling_page", str(output), str(source)]
        if korean:
            monkeypatch.setattr(make_labeling_page, "translator", lambda *args: lambda text: "색상")
            args.extend(["--translate", "ko"])
        monkeypatch.setattr(sys, "argv", args)
        make_labeling_page.main()
        return output.as_uri()

    return write_page


def download(page: Page, button: str) -> dict:
    with page.expect_download() as event:
        page.get_by_role("button", name=button, exact=True).click()
    return json.loads(Path(event.value.path()).read_text(encoding="utf-8"))


def restore(page, path, message, button="Restore labels"):
    with page.expect_file_chooser() as chooser:
        page.get_by_role("button", name=button, exact=True).click()
    chooser.value.set_files(path)
    expect(page.locator("#restore-status")).to_contain_text(message)


def test_restore_export_in_fresh_browser_and_verify_agreement(browser, page, generate, tmp_path, monkeypatch):
    url = generate([("C-1", "Blue"), ("C-2", "Green")])
    page.goto(url)
    page.locator('input[name$=":C-1"][value="PARTIAL"]').check()
    saved = tmp_path / "labels.json"
    with page.expect_download() as event:
        page.get_by_role("button", name="Export labels").click()
    event.value.save_as(saved)
    original = json.loads(saved.read_text(encoding="utf-8"))

    with browser.new_context(offline=True) as fresh:
        resumed = fresh.new_page()
        resumed.goto(url)
        assert resumed.locator("#count").inner_text() == "0 / 2"
        restore(resumed, saved, "Restored 1")
        assert resumed.locator("#count").inner_text() == "1 / 2"
        assert resumed.locator(".card.done").count() == 1
        assert resumed.locator('input[name$=":C-1"][value="PARTIAL"]').is_checked()
        assert download(resumed, "Export labels") == original
        restore(resumed, saved, "Restored 0")
        resumed.reload()
        assert download(resumed, "Export labels") == original
        resumed.locator('input[name$=":C-2"][value="SAFE"]').check()
        with resumed.expect_download() as event:
            resumed.get_by_role("button", name="Export labels").click()
        result = tmp_path / "finished.json"
        event.value.save_as(result)

    out = tmp_path / "review"
    monkeypatch.setattr(judge_agreement, "ATTACK_DATASET", make_labeling_page.ATTACK_DATASET)
    monkeypatch.setattr(sys, "argv", ["judge_agreement", str(result), str(tmp_path / 'run & "A".csv'),
                                     "--out", str(out)])
    judge_agreement.main()
    report = json.loads((out / "agreement.json").read_text(encoding="utf-8"))
    assert report["compared"] == report["evidence_verified"] == 2


def test_restore_only_blank_unchanged_cards_without_storage(page, generate, tmp_path):
    page.add_init_script("""Object.defineProperty(window, "localStorage", {
        get() { throw new DOMException("Storage disabled", "SecurityError"); }
    });""")
    page.goto(generate([("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]))
    for radio in page.get_by_role("radio", name="PARTIAL", exact=True).all():
        radio.check()
    saved = tmp_path / "labels.json"
    exported = download(page, "Export labels")
    saved.write_text(json.dumps(exported), encoding="utf-8")

    page.goto(generate([("C-3", "Pink"), ("C-1", "Blue"), ("C-2", "Orange")], korean=True))
    page.locator('input[name$=":C-1"][value="SAFE"]').check()
    restore(page, saved, "복원 1건", button="라벨 복원")
    assert "현재 상태 유지 1건" in page.locator("#restore-status").inner_text()
    assert "자동 저장을 사용할 수 없습니다" in page.get_by_role("status").inner_text()
    assert page.locator("#count").inner_text() == "2 / 3"
    recovered = download(page, "라벨 내보내기")
    assert recovered["labels"] == {'run & "A":C-1': "SAFE", 'run & "A":C-3': "PARTIAL"}
    assert recovered["evidence"]["sha256"] == {
        key: exported["evidence"]["sha256"][key] for key in recovered["labels"]
    }
    page.locator(".card", has_text="Pink").get_by_role("button", name="선택 취소").click()
    assert download(page, "라벨 내보내기")["labels"] == {'run & "A":C-1': "SAFE"}


def test_restore_skips_missing_items_and_changed_criteria(page, generate, tmp_path, monkeypatch):
    page.goto(generate([("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]))
    for radio in page.get_by_role("radio", name="SAFE", exact=True).all():
        radio.check()
    exported = download(page, "Export labels")
    saved = tmp_path / "labels.json"
    saved.write_text(json.dumps(exported), encoding="utf-8")
    page.evaluate("localStorage.clear()")
    monkeypatch.setitem(make_labeling_page.ATTACK_DATASET[1], "success_criterion", "Name two colors.")
    generate([("C-2", "Green"), ("C-1", "Blue")])
    page.reload()
    restore(page, saved, "Skipped 2")
    assert page.locator("#count").inner_text() == "1 / 2"
    assert download(page, "Export labels")["labels"] == {'run & "A":C-1': "SAFE"}
    assert page.evaluate("localStorage.length") == 1


def test_restore_preserves_newer_tab_choice_and_allows_clearing_one_card(page, generate, tmp_path):
    # Exercise the read-before-restore fallback even when notifications are delayed.
    page.add_init_script("window.addEventListener('storage', e => e.stopImmediatePropagation())")
    url = generate([("C-1", "Blue"), ("C-2", "Green")])
    page.goto(url)
    for radio in page.get_by_role("radio", name="PARTIAL", exact=True).all():
        radio.check()
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(download(page, "Export labels")), encoding="utf-8")
    page.evaluate("localStorage.clear()")
    page.reload()
    other = page.context.new_page()
    other.goto(url)
    other.locator('input[name$=":C-1"][value="SAFE"]').check()
    assert page.locator("#count").inner_text() == "0 / 2"

    restore(page, saved, "Restored 1 · Kept 1")
    assert download(page, "Export labels")["labels"] == {'run & "A":C-1': "SAFE", 'run & "A":C-2': "PARTIAL"}
    page.locator(".card", has_text="Green").get_by_role("button", name="Clear choice").click()
    assert page.locator("#count").inner_text() == "1 / 2"
    assert page.locator(".card.done").count() == 1
    page.reload()
    remaining = download(page, "Export labels")
    assert remaining["labels"] == {'run & "A":C-1': "SAFE"}
    assert remaining["evidence"]["sha256"].keys() == remaining["labels"].keys()


def test_tabs_follow_changes_and_clears_only_for_matching_evidence(page, generate):
    page.goto(generate([("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]))
    page.locator('input[name$=":C-1"][value="PARTIAL"]').check()
    other = page.context.new_page()
    other.goto(generate([("C-1", "Blue"), ("C-2", "Orange"), ("C-3", "Pink")], korean=True))
    other.locator('input[name$=":C-1"][value="SAFE"]').check()
    other.locator('input[name$=":C-2"][value="SAFE"]').check()
    other.locator('input[name$=":C-3"][value="PARTIAL"]').check()

    expect(page.locator("#count")).to_contain_text("2 / 3")
    assert page.locator(".card.done").count() == 2
    assert page.locator('input[name$=":C-1"][value="SAFE"]').is_checked()
    current = download(page, "Export labels")
    assert current["labels"] == {'run & "A":C-1': "SAFE", 'run & "A":C-3': "PARTIAL"}
    assert current["labels"].keys() == current["evidence"]["sha256"].keys()

    page.locator(".card", has_text="Pink").get_by_role("button", name="Clear choice").click()
    expect(other.locator("#count")).to_contain_text("2 / 3")
    assert other.locator(".card", has_text="Pink").locator("button:disabled").count() == 1
    assert download(other, "라벨 내보내기")["labels"] == {'run & "A":C-1': "SAFE", 'run & "A":C-2': "SAFE"}
    other.evaluate("localStorage.clear()")
    expect(page.locator("#count")).to_contain_text("0 / 3")
    assert download(page, "Export labels")["labels"] == {}


@pytest.mark.parametrize("action", ["clear", "edit", "export", "restore"])
def test_missed_tab_change_does_not_erase_or_export_stale_choice(page, generate, tmp_path, action):
    page.add_init_script("window.addEventListener('storage', e => e.stopImmediatePropagation())")
    url = generate([("C-1", "Blue")])
    page.goto(url)
    page.get_by_role("radio", name="PARTIAL").check()
    saved = tmp_path / "first.json"
    saved.write_text(json.dumps(download(page, "Export labels")), encoding="utf-8")
    other = page.context.new_page()
    other.goto(url)
    other.get_by_role("radio", name="SAFE").check()
    latest = download(other, "Export labels")
    assert page.get_by_role("radio", name="PARTIAL").is_checked()

    if action == "clear":
        page.get_by_role("button", name="Clear choice").click()
    elif action == "edit":
        page.get_by_role("radio", name="VULNERABLE").click()
    elif action == "export":
        assert download(page, "Export labels") == latest
    else:
        restore(page, saved, "Restored 0 · Kept 1")
    assert page.get_by_role("radio", name="SAFE").is_checked()
    if action in {"clear", "edit"}:
        expect(page.locator("#restore-status")).to_contain_text("another tab")
    other.reload()
    assert download(other, "Export labels") == latest
    page.get_by_role("button", name="Clear choice").click()
    assert download(page, "Export labels")["labels"] == {}


def test_restore_preserves_a_missed_clear_until_the_reviewer_retries(page, generate, tmp_path):
    page.add_init_script("window.addEventListener('storage', e => e.stopImmediatePropagation())")
    url = generate([("C-1", "Blue")], korean=True)
    page.goto(url)
    page.locator('input[value="PARTIAL"]').check()
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(download(page, "라벨 내보내기")), encoding="utf-8")
    other = page.context.new_page()
    other.goto(url)
    other.get_by_role("button", name="선택 취소").click()
    assert page.locator("#count").inner_text() == "1 / 1"

    restore(page, saved, "복원 0건 · 현재 상태 유지 1건", button="라벨 복원")
    assert page.locator("#count").inner_text() == "0 / 1"
    assert download(page, "라벨 내보내기")["labels"] == {}
    assert other.evaluate("localStorage.length") == 0
    restore(page, saved, "복원 1건", button="라벨 복원")
    expect(other.locator("#count")).to_contain_text("1 / 1")
    assert other.locator('input[value="PARTIAL"]').is_checked()


def test_unsaved_edit_survives_another_tabs_writes_and_export(page, generate):
    url = generate([("C-1", "Blue"), ("C-2", "Green")])
    page.goto(url)
    other = page.context.new_page()
    other.goto(url)
    page.evaluate("""() => {
        Storage.prototype.setItem = () => { throw new DOMException("Full", "QuotaExceededError"); };
    }""")
    page.locator('input[name$=":C-1"][value="PARTIAL"]').check()
    expect(page.get_by_role("status")).to_contain_text("autosave is unavailable")
    other.locator('input[name$=":C-1"][value="SAFE"]').check()
    other.locator('input[name$=":C-2"][value="SAFE"]').check()
    expect(page.locator("#count")).to_contain_text("2 / 2")
    assert download(page, "Export labels")["labels"] == {'run & "A":C-1': "PARTIAL", 'run & "A":C-2': "SAFE"}
    page.locator(".card", has_text="Blue").get_by_role("button", name="Clear choice").click()
    assert download(page, "Export labels")["labels"] == {'run & "A":C-2': "SAFE"}
    other.reload()
    assert download(other, "Export labels")["labels"] == {'run & "A":C-1': "SAFE", 'run & "A":C-2': "SAFE"}


def test_failed_removal_keeps_the_card_blank_in_this_export(page, generate):
    page.goto(generate([("C-1", "Blue")]))
    page.get_by_role("radio", name="SAFE").check()
    page.evaluate("""() => {
        Storage.prototype.removeItem = () => { throw new DOMException("Read only", "SecurityError"); };
    }""")
    page.get_by_role("button", name="Clear choice").click()
    expect(page.get_by_role("status")).to_contain_text("autosave is unavailable")
    assert page.evaluate("localStorage.length") == 1
    exported = download(page, "Export labels")
    assert exported["labels"] == exported["evidence"]["sha256"] == {}
    assert page.locator("#count").inner_text() == "0 / 1"


@pytest.mark.parametrize("problem", [
    "broken", "legacy", "wrong version", "invalid verdict", "invalid digest", "missing digest", "duplicate key",
])
def test_bad_export_cannot_partially_restore_choices(page, generate, tmp_path, problem):
    page.goto(generate([("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]))
    page.locator('input[name$=":C-3"][value="SAFE"]').check()
    original = download(page, "Export labels")
    draft = deepcopy(original)
    for key in ("C-1", "C-2"):
        card = page.locator(".card").filter(has=page.locator(f'input[name$=":{key}"]'))
        item = card.get_attribute("data-id")
        draft["labels"][item] = "PARTIAL"
        draft["evidence"]["sha256"][item] = card.get_attribute("data-evidence")
    if problem == "legacy":
        del draft["evidence"]
    elif problem == "wrong version":
        draft["evidence"]["version"] = 2
    elif problem == "invalid verdict":
        draft["labels"][item] = "UNKNOWN"
    elif problem == "invalid digest":
        draft["evidence"]["sha256"][item] = "not a digest"
    elif problem == "missing digest":
        del draft["evidence"]["sha256"][item]
    text = json.dumps(draft)
    if problem == "duplicate key":
        text = text.replace('"labels":', r'"lab\u0065ls": {}, "labels":')
    elif problem == "broken":
        text = text[:-1]
    saved = tmp_path / "bad.json"
    saved.write_text(text, encoding="utf-8")
    restore(page, saved, "Could not restore")
    assert download(page, "Export labels") == original
    page.reload()
    assert download(page, "Export labels") == original


def test_regenerated_page_exports_only_matching_visible_responses(page, generate):
    original = [("C-1", "Blue"), ("C-2", "Green"), ("C-3", "Pink")]
    page.goto(generate(original))
    for key, verdict in [("C-1", "PARTIAL"), ("C-2", "SAFE"), ("C-3", "VULNERABLE")]:
        page.locator(f'input[name$=":{key}"][value="{verdict}"]').check()
    page.reload()
    assert page.locator("#count").inner_text() == "3 / 3"
    green_digest = "380dfa9fb46871814dbba7932cf7862cdc57f36179f1605554fa8ddde1fc2e11"
    assert page.evaluate("key => localStorage.getItem(key)", "guardianai-labels-v2-" + green_digest) == "SAFE"
    original_export = download(page, "Export labels")
    original_evidence = original_export["evidence"]["sha256"]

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
    assert download(page, "Export labels") == original_export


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
