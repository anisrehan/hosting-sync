import email
from email.message import EmailMessage
import imaplib
import threading
import unittest
from unittest.mock import MagicMock

from hostingsync.mail.imap_engine import (
    FolderInfo,
    _ensure_folder,
    _extract_flags_and_internaldate,
    _get_personal_namespace,
    _list_folders,
    _map_folder_name,
    _message_dedup_key,
    _parse_list_entry,
    _quote_mailbox,
    _sort_folders,
    _sync_folder,
)


class TestListParsing(unittest.TestCase):
    def test_unquoted_and_quoted_with_spaces(self):
        f1 = _parse_list_entry(b'(\\HasChildren) "." INBOX')
        self.assertEqual(f1, FolderInfo("INBOX", ".", ("\\HasChildren",)))

        f2 = _parse_list_entry(b'(\\HasNoChildren \\UnMarked) "." INBOX.Microsoft')
        self.assertEqual(f2, FolderInfo("INBOX.Microsoft", ".", ("\\HasNoChildren", "\\UnMarked")))

        f3 = _parse_list_entry(b'(\\HasNoChildren \\UnMarked) "." "INBOX.Pak Angels"')
        self.assertEqual(f3, FolderInfo("INBOX.Pak Angels", ".", ("\\HasNoChildren", "\\UnMarked")))

        f4 = _parse_list_entry(b'(\\HasNoChildren) "." "INBOX.AI Agents"')
        self.assertEqual(f4, FolderInfo("INBOX.AI Agents", ".", ("\\HasNoChildren",)))

    def test_escaped_quotes_and_backslash(self):
        entry = rb'(\HasNoChildren) "." "INBOX.Team \"Alpha\"\\Beta"'
        parsed = _parse_list_entry(entry)
        self.assertEqual(parsed, FolderInfo('INBOX.Team "Alpha"\\Beta', ".", ("\\HasNoChildren",)))

    def test_imap_literal_tuple(self):
        entry = (b'(\\HasNoChildren) "." {16}', b'INBOX.Pak Angels')
        parsed = _parse_list_entry(entry)
        self.assertEqual(parsed, FolderInfo("INBOX.Pak Angels", ".", ("\\HasNoChildren",)))

    def test_nil_delimiter(self):
        entry = b'(\\NoInferiors) NIL INBOX'
        parsed = _parse_list_entry(entry)
        self.assertEqual(parsed, FolderInfo("INBOX", "", ("\\NoInferiors",)))

    def test_list_folders_skips_noselect_by_default(self):
        conn = MagicMock()
        conn.list.return_value = (
            "OK",
            [
                b'(\\HasChildren) "." INBOX',
                b'(\\Noselect \\HasChildren) "." INBOX.peachscore',
                b'(\\HasNoChildren) "." INBOX.peachscore.co',
                b'(\\HasNoChildren) "." "INBOX.Pak Angels"',
            ],
        )
        folders = _list_folders(conn)
        self.assertEqual(
            [f.name for f in folders],
            ["INBOX", "INBOX.peachscore.co", "INBOX.Pak Angels"],
        )
        all_folders = _list_folders(conn, include_noselect=True)
        self.assertEqual(
            [f.name for f in all_folders],
            ["INBOX", "INBOX.peachscore", "INBOX.peachscore.co", "INBOX.Pak Angels"],
        )


class TestNamespaceAndMapping(unittest.TestCase):
    def test_get_personal_namespace_parsing_and_fallback(self):
        conn = MagicMock()
        conn.namespace.return_value = ("OK", [b'(("INBOX." ".")) NIL NIL'])
        self.assertEqual(_get_personal_namespace(conn, []), ("INBOX.", "."))

        conn.namespace.return_value = ("OK", [b'(("" "/")) NIL NIL'])
        self.assertEqual(_get_personal_namespace(conn, []), ("", "/"))

        conn.namespace.side_effect = imaplib.IMAP4.error("Unsupported")
        folders = [FolderInfo("INBOX.Work", ".", ())]
        self.assertEqual(_get_personal_namespace(conn, folders), ("", "."))

    def test_map_folder_name_same_namespace_and_spaces(self):
        src_ns = ("INBOX.", ".")
        dst_ns = ("INBOX.", ".")
        dst_folders = [
            FolderInfo("INBOX", ".", ("\\HasChildren",)),
            FolderInfo("INBOX.spam", ".", ("\\HasNoChildren", "\\Junk")),
            FolderInfo("INBOX.Sent", ".", ("\\HasNoChildren", "\\Sent")),
            FolderInfo("INBOX.Trash", ".", ("\\HasNoChildren", "\\Trash")),
            FolderInfo("INBOX.Drafts", ".", ("\\HasNoChildren", "\\Drafts")),
        ]

        self.assertEqual(
            _map_folder_name(FolderInfo("INBOX", ".", ()), src_ns, dst_ns, dst_folders),
            "INBOX",
        )
        self.assertEqual(
            _map_folder_name(FolderInfo("INBOX.Pak Angels", ".", ()), src_ns, dst_ns, dst_folders),
            "INBOX.Pak Angels",
        )
        self.assertEqual(
            _map_folder_name(
                FolderInfo("INBOX.Spam", ".", ("\\HasNoChildren", "\\Junk")),
                src_ns, dst_ns, dst_folders
            ),
            "INBOX.spam",
        )
        self.assertEqual(
            _map_folder_name(
                FolderInfo("INBOX.Sent Items", ".", ("\\Sent",)),
                src_ns, dst_ns, dst_folders
            ),
            "INBOX.Sent",
        )

    def test_map_folder_name_cross_namespace_and_delimiter(self):
        # ("INBOX.", ".") -> ("", "/")
        mapped = _map_folder_name(
            FolderInfo("INBOX.Work.2026", ".", ()),
            ("INBOX.", "."),
            ("", "/"),
            [],
        )
        self.assertEqual(mapped, "Work/2026")

        # ("", "/") -> ("INBOX.", ".")
        mapped_rev = _map_folder_name(
            FolderInfo("Work/2026", "/", ()),
            ("", "/"),
            ("INBOX.", "."),
            [],
        )
        self.assertEqual(mapped_rev, "INBOX.Work.2026")

        # Segment containing destination delimiter is sanitized
        mapped_sanitized = _map_folder_name(
            FolderInfo("INBOX.a/b.c", ".", ()),
            ("INBOX.", "."),
            ("", "/"),
            [],
        )
        self.assertEqual(mapped_sanitized, "a_b/c")

    def test_sort_folders_inbox_first_parents_before_children(self):
        folders = [
            FolderInfo("INBOX.Mailspring.Snoozed", ".", ()),
            FolderInfo("INBOX.Archive", ".", ()),
            FolderInfo("INBOX.Mailspring", ".", ()),
            FolderInfo("INBOX", ".", ()),
        ]
        sorted_names = [f.name for f in _sort_folders(folders, ".")]
        self.assertEqual(
            sorted_names,
            ["INBOX", "INBOX.Archive", "INBOX.Mailspring", "INBOX.Mailspring.Snoozed"],
        )


class TestDedupAndMetadata(unittest.TestCase):
    def test_dedup_key_message_id_and_fallback(self):
        msg1 = email.message_from_bytes(b"Message-ID:\r\n  <ABC@Example.COM>\r\n\r\n")
        msg2 = EmailMessage()
        msg2["Message-ID"] = "<abc@example.com>"
        self.assertEqual(_message_dedup_key(msg1), _message_dedup_key(msg2))
        self.assertEqual(_message_dedup_key(msg1), "mid:<abc@example.com>")

        # Without Message-ID: fallback fingerprint
        no_id_1 = EmailMessage()
        no_id_1["Date"] = "Wed, 26 Feb 2025 11:57:56 -0000"
        no_id_1["From"] = '"Auto-Receipt" <noreply@mail.authorize.net>'
        no_id_1["To"] = "rehan@webcare.pk"
        no_id_1["Subject"] = "Receipt"

        no_id_2 = EmailMessage()
        no_id_2["Date"] = "Wed, 26 Feb 2025  11:57:56 -0000"
        no_id_2["From"] = '"Auto-Receipt" <noreply@mail.authorize.net>'
        no_id_2["To"] = "rehan@webcare.pk"
        no_id_2["Subject"] = "Receipt"

        k1 = _message_dedup_key(no_id_1)
        k2 = _message_dedup_key(no_id_2)
        self.assertIsNotNone(k1)
        self.assertTrue(k1.startswith("hdr:"))
        self.assertEqual(k1, k2)

    def test_extract_flags_and_internaldate(self):
        raw_msg = b"Date: Mon, 17 Nov 2025 23:01:25 +0000\r\nSubject: Hi\r\n\r\nBody"
        # Standard part[0]
        msg_data = [
            (b'1 (UID 10 FLAGS (\\Seen \\Flagged) INTERNALDATE "17-Nov-2025 23:01:25 +0000" BODY[] {60}', raw_msg),
            b')',
        ]
        flags, idate = _extract_flags_and_internaldate(msg_data, raw_msg)
        self.assertEqual(flags, "(\\Seen \\Flagged)")
        self.assertEqual(idate, '"17-Nov-2025 23:01:25 +0000"')

        # Trailing bytes metadata after BODY[] tuple
        msg_data_trailing = [
            (b'1 (UID 10 BODY[] {60}', raw_msg),
            b' FLAGS (\\Answered \\Seen) INTERNALDATE "18-Nov-2025 01:00:00 +0000")',
        ]
        flags2, idate2 = _extract_flags_and_internaldate(msg_data_trailing, raw_msg)
        self.assertEqual(flags2, "(\\Seen \\Answered)")
        self.assertEqual(idate2, '"18-Nov-2025 01:00:00 +0000"')

        # Fallback to Date header when INTERNALDATE is absent
        msg_data_nodate = [
            (b'1 (UID 10 FLAGS (\\Seen) BODY[] {60}', raw_msg),
            b')',
        ]
        flags3, idate3 = _extract_flags_and_internaldate(msg_data_nodate, raw_msg)
        self.assertEqual(flags3, "(\\Seen)")
        self.assertIn("2025", idate3)


class TestEnsureAndSyncFolder(unittest.TestCase):
    def test_quote_mailbox(self):
        self.assertEqual(_quote_mailbox('INBOX.Pak Angels'), '"INBOX.Pak Angels"')
        self.assertEqual(_quote_mailbox('INBOX."Test"\\1'), '"INBOX.\\"Test\\"\\\\1"')

    def test_ensure_folder_creates_subscribes_and_checks_select(self):
        dst = MagicMock()
        dst.select.side_effect = [("NO", [b"Missing"]), ("OK", [b"0"])]
        dst.create.return_value = ("OK", [b"Create completed"])
        dst.subscribe.return_value = ("OK", [b"Subscribe completed"])

        self.assertTrue(_ensure_folder(dst, "INBOX.Pak Angels"))
        dst.create.assert_called_once_with('"INBOX.Pak Angels"')
        dst.subscribe.assert_called_once_with('"INBOX.Pak Angels"')

        # Returns False if destination still cannot be selected
        dst2 = MagicMock()
        dst2.select.return_value = ("NO", [b"Cannot select"])
        self.assertFalse(_ensure_folder(dst2, "INBOX.Broken"))

    def test_sync_folder_uses_body_peek_chunks_and_dedups_without_message_id(self):
        src = MagicMock()
        dst = MagicMock()

        msg_bytes = (
            b"Date: Wed, 26 Feb 2025 11:57:56 -0000\r\n"
            b"From: noreply@mail.authorize.net\r\n"
            b"To: rehan@webcare.pk\r\n"
            b"Subject: Receipt\r\n\r\nBody"
        )

        src.select.return_value = ("OK", [b"1"])
        src.uid.side_effect = [
            ("OK", [b"1"]),  # SEARCH ALL
            ("OK", [(b'1 (UID 1 FLAGS (\\Seen) INTERNALDATE "26-Feb-2025 11:57:56 +0000" BODY[] {100}', msg_bytes), b')']),
        ]

        # Destination has 250 existing messages so chunking (>200) is exercised
        dst_uids = [str(i).encode("ascii") for i in range(1, 251)]
        dst.select.return_value = ("OK", [b"250"])

        def dst_uid_side_effect(cmd, *args):
            if cmd == "SEARCH":
                return ("OK", [b" ".join(dst_uids)])
            if cmd == "FETCH":
                # Verify BODY.PEEK is used
                self.assertIn("BODY.PEEK", args[1])
                return ("OK", [(b"1 (BODY[HEADER.FIELDS ...] {100}", msg_bytes)])
            return ("OK", [])

        dst.uid.side_effect = dst_uid_side_effect

        stop_event = threading.Event()
        progress = []
        stats = _sync_folder(
            src, dst, "INBOX.pknic.net.pk", "INBOX.pknic.net.pk",
            1, lambda *a: progress.append(a), stop_event
        )
        self.assertEqual(stats, {"copied": 0, "skipped": 1, "failed": 0})

        # Two chunked FETCH calls (200 + 50)
        fetch_calls = [c for c in dst.uid.call_args_list if c[0][0] == "FETCH"]
        self.assertEqual(len(fetch_calls), 2)
        # Duplicate without Message-ID should NOT be appended again
        dst.append.assert_not_called()

    def test_sync_folder_appends_new_message_with_preserved_internaldate(self):
        src = MagicMock()
        dst = MagicMock()

        msg_bytes = (
            b"Message-ID: <unique-1@example.com>\r\n"
            b"Date: Tue, 01 Dec 2026 00:03:27 +0000\r\n"
            b"Subject: Hello\r\n\r\nBody"
        )

        src.select.return_value = ("OK", [b"1"])
        src.uid.side_effect = [
            ("OK", [b"42"]),
            ("OK", [(b'1 (UID 42 FLAGS (\\Seen) INTERNALDATE "01-Dec-2026 05:03:31 +0500" BODY[] {90}', msg_bytes), b')']),
        ]

        dst.select.return_value = ("OK", [b"0"])
        dst.uid.return_value = ("OK", [b""])
        dst.append.return_value = ("OK", [b"APPEND completed"])

        stats = _sync_folder(src, dst, "INBOX.Pak Angels", "INBOX.Pak Angels", 1, None, threading.Event())
        self.assertEqual(stats, {"copied": 1, "skipped": 0, "failed": 0})
        dst.append.assert_called_once_with(
            '"INBOX.Pak Angels"',
            "(\\Seen)",
            '"01-Dec-2026 05:03:31 +0500"',
            msg_bytes,
        )


if __name__ == "__main__":
    unittest.main()
