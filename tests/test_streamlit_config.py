"""The app uses GEMINI_API_KEY from .env without asking, so it must not listen on the network by default."""
import tomllib
from pathlib import Path

CONFIG = Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml"


def test_server_listens_on_this_computer_only():
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    assert config["server"]["address"] == "localhost"
