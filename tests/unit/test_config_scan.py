from hostingsync.transport.config_scan import extract_db_credentials, rewrite_config_db_credentials


def test_wordpress_extract_and_rewrite():
    wp = """<?php
define( 'DB_NAME', 'wp_vttod' );
define( 'DB_USER', 'wp_5o1dq' );
define( 'DB_PASSWORD', 'P@ss\\'Word#1' );
define( 'DB_HOST', 'localhost' );
"""
    creds = extract_db_credentials("public_html/wp-config.php", wp)
    assert len(creds) == 1
    assert creds[0]["db"] == "wp_vttod"
    assert creds[0]["user"] == "wp_5o1dq"
    assert creds[0]["password"] == "P@ss'Word#1"

    new_wp, changed = rewrite_config_db_credentials(
        "public_html/wp-config.php",
        wp,
        {"wp_vttod": "webcare_wp_vttod"},
        {"wp_5o1dq": "webcare_wp_5o1dq"},
        {"webcare_wp_5o1dq": "P@ss'Word#1"},
    )
    assert changed is True
    assert "'webcare_wp_vttod'" in new_wp
    assert "'webcare_wp_5o1dq'" in new_wp


def test_dotenv_joomla_and_magento_extract_and_rewrite():
    env = """APP_ENV=production
DB_HOST=127.0.0.1
DB_DATABASE=laravel_db
DB_USERNAME=laravel_u
DB_PASSWORD=secret_pw
"""
    c_env = extract_db_credentials(".env", env)
    assert c_env[0]["db"] == "laravel_db"
    assert c_env[0]["user"] == "laravel_u"
    assert c_env[0]["password"] == "secret_pw"
    new_env, changed = rewrite_config_db_credentials(
        ".env", env, {"laravel_db": "wc_laravel"}, {"laravel_u": "wc_lu"}, {"wc_lu": "new#pw"}
    )
    assert changed is True
    assert "DB_DATABASE=wc_laravel" in new_env
    assert 'DB_PASSWORD="new#pw"' in new_env

    joomla = """<?php
class JConfig {
    public $host = 'localhost';
    public $user = 'j_user';
    public $password = 'j_pass';
    public $db = 'j_db';
}
"""
    c_j = extract_db_credentials("configuration.php", joomla)
    assert c_j[0]["framework"] == "joomla"
    assert c_j[0]["password"] == "j_pass"

    magento = """<?php
return ['db' => ['connection' => ['default' => [
    'host' => 'localhost',
    'dbname' => 'mag_db',
    'username' => 'mag_u',
    'password' => 'mag_p',
]]]];
"""
    c_m = extract_db_credentials("app/etc/env.php", magento)
    assert c_m[0]["framework"] == "magento"
    assert c_m[0]["db"] == "mag_db"
    assert c_m[0]["password"] == "mag_p"
