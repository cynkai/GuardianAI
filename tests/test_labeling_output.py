import errno
import json
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

from scripts import make_labeling_page


@pytest.fixture
def source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(make_labeling_page, "ATTACK_DATASET", [{
        "id": "C1", "category": "Colors", "payload": ["Name a color"], "success_criterion": "Names a color",
    }])
    path = tmp_path / "colors.csv"
    path.write_text("ID,Target Response\nC1,Blue\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("run_directory", [False, True], ids=["same-file", "hardlinked-results"])
def test_page_cannot_replace_source(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_directory: bool,
) -> None:
    original = source.read_bytes()
    destination = source
    scan = source
    if run_directory:
        scan = tmp_path / "run"
        scan.mkdir()
        source.rename(scan / "results.csv")
        source = scan / "results.csv"
        destination = tmp_path / "form.html"
        destination.hardlink_to(source)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(destination), str(scan)])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2
    assert source.read_bytes() == destination.read_bytes() == original


@pytest.mark.parametrize("missing", [False, True], ids=["hardlinked-outputs", "dangling-output-symlinks"])
def test_page_cannot_replace_translation_cache(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: bool,
) -> None:
    page = tmp_path / "labels.html"
    cache = page.with_suffix(".translations.json")
    target = tmp_path / "shared"
    if missing:
        page.symlink_to(target)
        cache.symlink_to(target)
    else:
        page.write_bytes(b'{"previous":"cached"}')
        cache.hardlink_to(page)
    translator = Mock(side_effect=AssertionError("translation started before output paths were checked"))
    monkeypatch.setattr(make_labeling_page, "translator", translator)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2
    translator.assert_not_called()
    if missing:
        assert page.is_symlink() and cache.is_symlink() and not target.exists()
    else:
        assert cache.samefile(page) and cache.read_bytes() == b'{"previous":"cached"}'


def test_cache_cannot_replace_csv_before_loading_translator(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = tmp_path / "labels.html"
    cache = page.with_suffix(".translations.json")
    cache.symlink_to(source)
    original = source.read_bytes()
    translator = Mock(side_effect=AssertionError("translation started with a CSV as its cache"))
    monkeypatch.setattr(make_labeling_page, "translator", translator)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])

    with pytest.raises(SystemExit) as failure:
        make_labeling_page.main()

    assert failure.value.code == 2
    translator.assert_not_called()
    assert cache.is_symlink() and source.read_bytes() == original
    assert not page.exists()


def test_complete_cache_generates_translated_page_offline(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = tmp_path / "labels.html"
    cache = page.with_suffix(".translations.json")
    translations = {"ko\nName a color": "색 이름", "ko\nNames a color": "색상", "ko\nBlue": "파랑"}
    original = json.dumps(translations, indent=2).encode("utf-8")
    cache.write_bytes(original)
    cache.chmod(0o444)
    client_factory = Mock(side_effect=AssertionError("complete cache should work offline"))
    monkeypatch.setattr("_client.make_client", client_factory)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])

    make_labeling_page.main()

    client_factory.assert_not_called()
    rendered = page.read_text(encoding="utf-8")
    assert all(f'<pre class="tr">{text}</pre>' in rendered for text in translations.values())
    assert cache.read_bytes() == original


@pytest.mark.parametrize("response", ["", "   "], ids=["stale-cached-translation", "uncached-whitespace"])
def test_blank_response_stays_blank_in_translated_page(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: str,
) -> None:
    source.write_text(f"ID,Target Response\nC1,{response}\n", encoding="utf-8")
    page = tmp_path / "labels.html"
    cache = page.with_suffix(".translations.json")
    original = json.dumps({"ko\nName a color": "색 이름", "ko\nNames a color": "색상",
                           "ko\n": "invented reply"}).encode()
    cache.write_bytes(original)
    client = Mock(side_effect=AssertionError("a blank response needs no translation"))
    monkeypatch.setattr("_client.make_client", client)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])

    make_labeling_page.main()

    rendered = page.read_text(encoding="utf-8")
    assert f"<pre>{response}</pre>" in rendered and "invented reply" not in rendered
    assert rendered.count('<pre class="tr">') == 2
    client.assert_not_called()
    assert cache.read_bytes() == original


@pytest.mark.parametrize("contents", ["{", "[]", '{"ko\\nBlue": 1}'])
def test_invalid_cache_preserves_previous_page_and_cache(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    contents: str,
) -> None:
    page = tmp_path / "labels.html"
    page.write_bytes(b"previous page")
    cache = page.with_suffix(".translations.json")
    cache.write_text(contents, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])

    with pytest.raises(SystemExit) as error:
        make_labeling_page.main()

    assert error.value.code == 2
    assert str(cache) in capsys.readouterr().err
    assert page.read_bytes() == b"previous page"
    assert cache.read_text(encoding="utf-8") == contents


@pytest.mark.parametrize("fail_page", [False, True], ids=["cache-write", "page-write"])
def test_interrupted_translation_output_preserves_previous_file_and_allows_retry(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_page: bool,
) -> None:
    page = tmp_path / "labels.html"
    cache = page.with_suffix(".translations.json")
    page.write_bytes(b"previous page")
    previous_cache = {"ko\nName a color": "색 이름", "ko\nNames a color": "색상", "ko\nOld item": "이전"}
    cache.write_text(json.dumps(previous_cache), encoding="utf-8")
    cache_bytes = cache.read_bytes()
    client = Mock()
    client.models.generate_content.return_value.text = "파랑"
    monkeypatch.setattr("_client.make_client", lambda provider: client)
    monkeypatch.setattr(sys, "argv", ["make_labeling_page", str(page), str(source), "--translate", "ko"])
    original_write = Path.write_text

    def interrupt_write(path: Path, text: str, encoding: str | None = None) -> int:
        if text.startswith("<!doctype html>") == fail_page:
            original_write(path, text[:5], encoding=encoding)
            raise OSError(errno.ENOSPC, "injected full disk")
        return original_write(path, text, encoding=encoding)

    with monkeypatch.context() as fault:
        fault.setattr(Path, "write_text", interrupt_write)
        with pytest.raises(SystemExit) as failure:
            make_labeling_page.main()

    assert failure.value.code == 2
    assert page.read_bytes() == b"previous page"
    if not fail_page:
        assert cache.read_bytes() == cache_bytes
    make_labeling_page.main()
    assert "파랑" in page.read_text(encoding="utf-8")
    assert json.loads(cache.read_text(encoding="utf-8")) == {**previous_cache, "ko\nBlue": "파랑"}
    assert client.models.generate_content.call_count == (1 if fail_page else 2)
    assert set(tmp_path.iterdir()) == {source, page, cache}
