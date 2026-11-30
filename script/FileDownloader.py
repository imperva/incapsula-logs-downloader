import urllib3.exceptions

from DownloadErrors import (ConnectionFailure, NotFoundError, RateLimitedError, ServerError,
                            UnauthorizedError)

MAX_RETRY_AFTER_SECONDS = 3600
TRANSPORT_RETRIES = urllib3.Retry(total=3, respect_retry_after_header=False)


class FileDownloader:

    def __init__(self, config, logger, timeout=20, pool_size=1):
        self.config = config
        self.logger = logger
        pool = {"timeout": timeout, "maxsize": pool_size, "cert_reqs": "CERT_REQUIRED"}
        if self._uses_custom_ca():
            pool["ca_certs"] = self.config.CUSTOM_CA_FILE
        if self._uses_proxy():
            self.logger.info("Using proxy %s" % self.config.PROXY_SERVER)
            self.https = urllib3.ProxyManager(self.config.PROXY_SERVER, **pool)
        else:
            self.https = urllib3.PoolManager(**pool)

    def _uses_proxy(self):
        return self.config.USE_PROXY == "YES" and self.config.USE_CUSTOM_CA_FILE in ("YES", "NO")

    def _uses_custom_ca(self):
        return self.config.USE_CUSTOM_CA_FILE == "YES" and self.config.USE_PROXY in ("YES", "NO")

    def request_file_content(self, url):
        auth_header = urllib3.make_headers(basic_auth="%s:%s" % (self.config.API_ID, self.config.API_KEY))
        try:
            response = self.https.request("GET", url, headers=auth_header, retries=TRANSPORT_RETRIES)
        except urllib3.exceptions.HTTPError as error:
            self.logger.error("Connection error while requesting %s: %s", url, error)
            raise ConnectionFailure("Connection error") from error
        try:
            return self._content_of(response, url)
        finally:
            response.close()

    def _content_of(self, response, url):
        status = response.status
        if status == 200:
            self.logger.info("Downloaded %s" % url)
            return response.data
        if status == 404:
            self.logger.warning("Could not find file %s. Response code is %s", url, status)
            raise NotFoundError(url)
        if status == 401:
            self.logger.error("Authorization error - Failed to download file %s. Response code is %s", url, status)
            raise UnauthorizedError("Authorization error")
        if status == 429:
            self.logger.error("Rate limit exceeded - Failed to download file %s. Response code is %s", url, status)
            raise RateLimitedError(self._retry_after(response))
        self.logger.error("Failed to download file %s. Response code is %s.", url, status)
        raise ServerError(status)

    @staticmethod
    def _retry_after(response):
        value = response.headers.get("Retry-After")
        if value is None or not value.strip().isdigit():
            return None
        return min(int(value.strip()), MAX_RETRY_AFTER_SECONDS)
