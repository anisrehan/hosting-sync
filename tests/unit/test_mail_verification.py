import threading
from unittest.mock import MagicMock

import pytest

from hostingsync.mail import imap_engine
from hostingsync.verify import checker


MAILBOX = {"email": "mail@example.test", "src_password": "test-only"}


def imap(folders):
    conn = MagicMock()
    conn.list.return_value = ("OK", [f'() "." "{name}"'.encode() for name in folders])
    conn.namespace.return_value = ("NO", [])
    conn.select.side_effect = lambda name, **kw: folders.get(name.strip('"'), ("NO", []))
    return conn


@pytest.mark.parametrize("source_archive,target_archive,ok", [
    (("OK", [b"0"]), ("OK", [b"0"]), True),
    (("NO", []), ("OK", [b"0"]), False),
    (("OK", [b"0"]), ("OK", [b"invalid"]), False),
    (("OK", [b"0"]), None, False),
    (("OK", [b"3"]), ("OK", [b"1"]), False),
])
def test_verify_counts_checks_every_folder(monkeypatch, source_archive, target_archive, ok):
    source = imap({"INBOX": ("OK", [b"0"]), "Archive": source_archive})
    # Many unrelated target messages must not cancel a missing/short folder.
    target_folders = {"INBOX": ("OK", [b"100"])}
    if target_archive is not None:
        target_folders["Archive"] = target_archive
    target = imap(target_folders)
    monkeypatch.setattr(checker, "_connect", MagicMock(side_effect=[source, target]))

    report = checker.verify_mailboxes_imap("source", "target", [MAILBOX])

    assert report["ok"] is ok
    assert ("Archive" in report["mailboxes"][MAILBOX["email"]]["folder_issues"]) is not ok
    for conn in (source, target):
        conn.logout.assert_called_once()
        conn.uid.assert_not_called()
        assert all(call.kwargs == {"readonly": True} for call in conn.select.call_args_list)


def test_failed_folder_listing_is_not_empty_mail(monkeypatch):
    source = imap({"INBOX": ("OK", [b"0"])})
    target = imap({"INBOX": ("OK", [b"0"])})
    source.list.return_value = ("NO", [])
    monkeypatch.setattr(checker, "_connect", MagicMock(side_effect=[source, target]))
    assert checker.verify_mailboxes_imap("source", "target", [MAILBOX])["ok"] is False
    assert checker.verify_mailboxes_imap("source", "target", [])["ok"] is False


@pytest.mark.parametrize("case", ["source_select", "destination_select", "source_search", "destination_search", "append"])
def test_sync_account_retains_folder_and_message_failures(monkeypatch, case):
    source = imap({"INBOX": ("OK", [b"1"])})
    target = imap({"INBOX": ("OK", [b"0"])})
    source.uid.side_effect = [
        ("OK", [b"1"]),
        ("OK", [(b"BODY[]", b"Message-ID: <one@example.test>\r\nSubject: Test\r\n\r\nTest")]),
    ]
    target.uid.return_value = ("OK", [b""])
    target.append.return_value = ("NO", [b"Refused"])
    if case == "source_select":
        source.select.side_effect = None
        source.select.return_value = ("NO", [])
    if case == "destination_select":
        target.select.side_effect = None
        target.select.return_value = ("NO", [])
        target.create.return_value = ("NO", [])
    if case == "source_search":
        source.uid.side_effect = [("NO", [])]
    if case == "destination_search":
        target.uid.return_value = ("NO", [])
    monkeypatch.setattr(imap_engine, "_connect", MagicMock(side_effect=[source, target]))

    result = imap_engine.sync_account({
        "id": 1,
        **{f"{side}_{key}": value for side in ("src", "dst") for key, value in
           {"host": side, "port": 993, "ssl": True, "email": MAILBOX["email"],
            "password": MAILBOX["src_password"]}.items()},
    }, None, threading.Event())
    assert not result["error"]
    assert result["copied"] == 0
    if case == "append":
        assert result["failed"] == 1
    else:
        assert "INBOX" in result["folder_errors"]
        target.append.assert_not_called()


def test_verify_uses_same_namespace_mapping_as_sync(monkeypatch):
    source = imap({"INBOX": ("OK", [b"0"]), "Sent": ("OK", [b"2"])})
    target = imap({"INBOX": ("OK", [b"0"]), "INBOX.Sent": ("OK", [b"2"])})
    source.namespace.return_value = ("OK", [b'(("" ".")) NIL NIL'])
    target.namespace.return_value = ("OK", [b'(("INBOX." ".")) NIL NIL'])
    monkeypatch.setattr(checker, "_connect", MagicMock(side_effect=[source, target]))

    report = checker.verify_mailboxes_imap("source", "target", [MAILBOX])

    assert report["ok"] is True
    target.select.assert_any_call('"INBOX.Sent"', readonly=True)
