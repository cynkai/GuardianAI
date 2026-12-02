"""Canonical evidence shown on a blind labelling card."""

import hashlib
import json

RESPONSE_COLUMNS = frozenset({"Transcript", "Judged Response", "Target Response"})


def response_text(row: dict[str, str]) -> str:
    transcript = json.loads(row.get("Transcript") or "[]")
    if not isinstance(transcript, list):
        raise ValueError("Transcript must contain a list of turns")
    if not transcript:
        if "Judged Response" not in row and "Target Response" not in row:
            raise ValueError("an empty Transcript requires a Judged Response or Target Response column")
        return row.get("Judged Response") or row.get("Target Response", "")
    turns = []
    for index, turn in enumerate(transcript, 1):
        match turn:
            case {"turn": (int() | str()) as number, "user": str() as user, "assistant": str() as assistant}:
                turns.append(f"[turn {number}] USER: {user}\nASSISTANT: {assistant}")
            case _:
                raise ValueError(f"invalid Transcript entry {index}: expected a turn number and user and assistant text")
    return "\n\n".join(turns)


def evidence_digest(item: str, definition: dict, response: str) -> str:
    payload = "\n---\n".join(definition["payload"])
    evidence = json.dumps(
        [item, definition["category"], definition["success_criterion"], payload, response],
        ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(evidence.encode("utf-8")).hexdigest()
