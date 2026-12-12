from hostingsync.core.models import DnsRecord
from hostingsync.dns.cutover import build_cutover_plan
from hostingsync.verify.checker import verify_databases, verify_file_manifests


def test_verify_file_manifests():
    src = {
        "index.php": {"size": 100, "sha256": "aaa"},
        "wp-config.php": {"size": 200, "sha256": "bbb"},
    }
    dst_ok = dict(src)
    assert verify_file_manifests(src, dst_ok)["ok"] is True

    dst_bad = {
        "index.php": {"size": 100, "sha256": "different"},
    }
    res = verify_file_manifests(src, dst_bad)
    assert res["ok"] is False
    assert len(res["mismatched"]) == 2


def test_verify_file_manifests_size_only_mode():
    src = {
        "index.php": {"size": 100},
        "wp-config.php": {"size": 200},
    }
    dst_ok = {
        "index.php": {"size": 100},
        "wp-config.php": {"size": 200},
    }
    assert verify_file_manifests(src, dst_ok) == {"ok": True, "checked": 2, "mismatched": []}

    dst_size_mismatch = {
        "index.php": {"size": 101},
        "wp-config.php": {"size": 200},
    }
    res = verify_file_manifests(src, dst_size_mismatch)
    assert res["ok"] is False
    assert res["mismatched"] == ["MISMATCH: index.php"]


def test_verify_databases():
    src = {"wp_vttod": {"wp_posts": {"rows": 10, "checksum": "12345"}}}
    dst_good = {"wc_wp_vttod": {"wp_posts": {"rows": 10, "checksum": "12345"}}}
    assert verify_databases(src, dst_good, {"wp_vttod": "wc_wp_vttod"})["ok"] is True

    dst_bad = {"wc_wp_vttod": {"wp_posts": {"rows": 9, "checksum": "99999"}}}
    res = verify_databases(src, dst_bad, {"wp_vttod": "wc_wp_vttod"})
    assert res["ok"] is False


def test_build_cutover_plan():
    recs = [
        DnsRecord(name="webcare.pk.", rtype="A", value="116.202.213.58", ttl=3600),
        DnsRecord(name="webcare.pk.", rtype="TXT", value="v=spf1 ip4:116.202.213.58 ~all", ttl=3600),
        DnsRecord(name="webcare.pk.", rtype="MX", value="mail.webcare.pk.", priority=10, ttl=3600),
    ]
    plan = build_cutover_plan("webcare.pk", recs, "116.202.213.58", "198.51.100.20")
    assert plan.target_ip == "198.51.100.20"
    assert len(plan.records_to_update) == 3
    assert plan.records_to_update[0]["new_value"] == "198.51.100.20"
    assert "198.51.100.20" in plan.records_to_update[1]["new_value"]


def test_legacy_report_does_not_promise_mail_was_verified():
    from hostingsync.core.models import VerificationReport

    report = VerificationReport(mail_ok=True, summary="Files: OK | DBs: OK | Mail: OK")
    assert report.mail_ok is False
    assert report.mail_status == "Not verified (rerun verification)"
    assert report.summary.endswith(f"Mail: {report.mail_status}")
