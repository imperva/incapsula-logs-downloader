import pytest

pytest.importorskip("M2Crypto")
pytest.importorskip("Crypto")

from LogDecryptor import LogDecryptor  # noqa: E402
from encrypted_files import compress_log, encrypt_log, generate_key_pair, install_private_key  # noqa: E402

pytestmark = pytest.mark.requires_crypto

PLAIN = b"CEF:0|Imperva|test|1|event\n" * 50


@pytest.fixture
def decryptor(workspace, silent_logger):
    return LogDecryptor(str(workspace.config), silent_logger)


def test_content_without_header_is_returned_unchanged(decryptor):
    assert decryptor.decrypt(PLAIN, "123_1.log") == PLAIN


def test_compressed_content_without_key_is_inflated(decryptor):
    assert decryptor.decrypt(compress_log(PLAIN), "123_1.log") == PLAIN


def test_uncompressed_content_after_header_is_returned_as_is(decryptor):
    content = b"checksum:unused\n|==|\n" + PLAIN
    assert decryptor.decrypt(content, "123_1.log") == PLAIN


def test_encrypted_content_round_trips(decryptor, workspace):
    key_pair = generate_key_pair("1")
    install_private_key(workspace.config, key_pair)
    assert decryptor.decrypt(encrypt_log(PLAIN, key_pair), "123_1.log") == PLAIN


def test_encrypted_content_without_keys_directory_raises(decryptor):
    content = encrypt_log(PLAIN, generate_key_pair("1"))
    with pytest.raises(Exception, match="No encryption keys directory"):
        decryptor.decrypt(content, "123_1.log")


def test_encrypted_content_with_unknown_public_key_raises(decryptor, workspace):
    install_private_key(workspace.config, generate_key_pair("2"))
    content = encrypt_log(PLAIN, generate_key_pair("1"))
    with pytest.raises(Exception, match="Failed to find a proper certificate"):
        decryptor.decrypt(content, "123_1.log")


def test_encrypted_content_with_the_wrong_private_key_never_yields_the_plain_text(decryptor, workspace):
    install_private_key(workspace.config, generate_key_pair("1"))
    content = encrypt_log(PLAIN, generate_key_pair("1"))
    try:
        result = decryptor.decrypt(content, "123_1.log")
    except Exception:
        return
    assert result != PLAIN


def test_more_than_one_separator_is_treated_as_unstructured_content(decryptor):
    content = b"a\n|==|\nb\n|==|\nc"
    assert decryptor.decrypt(content, "123_1.log") == content
