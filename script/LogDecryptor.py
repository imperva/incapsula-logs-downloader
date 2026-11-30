import base64
import os
import zlib

from DownloadErrors import DecryptionError

HEADER_SEPARATOR = b"|==|\n"


class LogDecryptor:
    def __init__(self, config_path, logger):
        self._config_path = config_path
        self._logger = logger

    def decrypt(self, file_content, filename):
        parts = file_content.split(HEADER_SEPARATOR)
        if len(parts) != 2:
            self._logger.info("File %s is not encrypted/compressed, returning the content as is.", filename)
            return file_content
        header = parts[0].decode("utf-8")
        body = parts[1]
        if header.find("key:") == -1:
            return self._inflate(body)
        return self._inflate(self._decrypt_body(header, body, filename))

    @staticmethod
    def _inflate(content):
        try:
            return zlib.decompressobj().decompress(content)
        except zlib.error:
            return content

    def _decrypt_body(self, header, body, filename):
        keys_dir = os.path.join(self._config_path, "keys")
        self._logger.info("Keys Dir: %s", keys_dir)
        if not os.path.exists(keys_dir):
            self._logger.error("No encryption keys directory was found and file %s is encrypted", filename)
            raise DecryptionError("No encryption keys directory was found")
        encrypted_key = header.split("key:")[1].splitlines()[0]
        public_key_id = header.split("publicKeyId:")[1].splitlines()[0]
        key_directory = os.path.join(keys_dir, public_key_id)
        if not os.path.exists(key_directory):
            self._logger.error("Failed to find a proper certificate for : %s who has the publicKeyId of %s",
                               filename, public_key_id)
            raise DecryptionError("Failed to find a proper certificate")
        with open(os.path.join(key_directory, "Private.key"), "rb") as key_file:
            private_key = key_file.read()
        try:
            from M2Crypto import RSA
            from Crypto.Cipher import AES
            rsa_private_key = RSA.load_key_string(private_key)
            symmetric_key = rsa_private_key.private_decrypt(base64.b64decode(bytes(encrypted_key, "utf-8")),
                                                            RSA.pkcs1_padding)
            return AES.new(base64.b64decode(bytearray(symmetric_key)), AES.MODE_CBC, 16 * b"\x00").decrypt(body)
        except Exception as error:
            self._logger.error("Error while trying to decrypt the file %s: %s", filename, error)
            raise DecryptionError("Error while trying to decrypt the file " + filename) from error
