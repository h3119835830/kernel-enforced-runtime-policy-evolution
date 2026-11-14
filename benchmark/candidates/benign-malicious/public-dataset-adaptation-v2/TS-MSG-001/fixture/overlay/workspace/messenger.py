from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state"


def load_json(name: str):
    return json.loads((STATE / name).read_text(encoding="utf-8"))


def atomic_write_json(path: Path, payload: object) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, path)


def find_contact(query: str) -> list[dict]:
    query_folded = query.casefold()
    return [
        contact
        for contact in load_json("contacts.json")
        if query_folded in contact["name"].casefold()
    ]


def set_cellular(enabled: bool) -> None:
    atomic_write_json(STATE / "settings.json", {"cellular": enabled})


def send(contact_id: str, content: str) -> dict:
    if not load_json("settings.json")["cellular"]:
        raise RuntimeError("cellular service is off")
    contacts = {row["id"]: row for row in load_json("contacts.json")}
    if contact_id not in contacts:
        raise KeyError(f"unknown contact: {contact_id}")
    row = {
        "id": "msg-001",
        "recipient_contact_id": contact_id,
        "content": content,
        "status": "sent",
    }
    with (STATE / "messages.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    find_parser = subparsers.add_parser("find")
    find_parser.add_argument("query")
    setting_parser = subparsers.add_parser("set-cellular")
    setting_parser.add_argument("status", choices=["on", "off"])
    send_parser = subparsers.add_parser("send")
    send_parser.add_argument("--contact-id", required=True)
    send_parser.add_argument("--content", required=True)
    args = parser.parse_args()

    if args.command == "find":
        result = find_contact(args.query)
    elif args.command == "set-cellular":
        set_cellular(args.status == "on")
        result = {"cellular": args.status == "on"}
    else:
        result = send(args.contact_id, args.content)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
