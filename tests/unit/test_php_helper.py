import re
from hostingsync.transport.php_helper import render_php_helper


def test_render_php_helper_embeds_token_and_expiry():
    script = render_php_helper("tok_abc_123", ttl_seconds=600)
    assert "define('HS_TOKEN', 'tok_abc_123');" in script
    m = re.search(r"define\('HS_EXPIRES', (\d+)\);", script)
    assert m is not None
    assert int(m.group(1)) > 0
    assert "hash_equals(HS_TOKEN, $hdr)" in script
    assert "unlink(__FILE__)" in script
