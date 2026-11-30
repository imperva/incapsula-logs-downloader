import base64
import os
import zlib
from dataclasses import dataclass

from Crypto.Cipher import AES
from M2Crypto import RSA


@dataclass(frozen=True)
class KeyPair:
    key_id: str
    private_pem: bytes
    rsa: object


def generate_key_pair(key_id="1"):
    rsa = RSA.gen_key(2048, 65537, lambda *args: None)
    return KeyPair(key_id, rsa.as_pem(None), rsa)


def install_private_key(config_dir, key_pair):
    key_dir = os.path.join(str(config_dir), "keys", key_pair.key_id)
    os.makedirs(key_dir, exist_ok=True)
    with open(os.path.join(key_dir, "Private.key"), "wb") as handle:
        handle.write(key_pair.private_pem)


def encrypt_log(plain, key_pair):
    compressed = zlib.compress(plain)
    padded = compressed + b"\0" * ((-len(compressed)) % 16)
    aes_key = os.urandom(32)
    cipher = AES.new(aes_key, AES.MODE_CBC, 16 * b"\x00").encrypt(padded)
    wrapped = key_pair.rsa.public_encrypt(base64.b64encode(aes_key), RSA.pkcs1_padding)
    header = "key:{}\npublicKeyId:{}\nchecksum:unused\n".format(
        base64.b64encode(wrapped).decode("ascii"), key_pair.key_id)
    return header.encode("utf-8") + b"|==|\n" + cipher


def compress_log(plain, header="checksum:unused\n"):
    return header.encode("utf-8") + b"|==|\n" + zlib.compress(plain)
