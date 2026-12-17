import json
import time
import requests
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter
import urllib3


# Create an HTTP client to send messages to Splunk HEC
# TODO ----this is something that can handle multiple types of HTTP post if only to modify the ApiKey and body
class HttpClient:
    BATCH_SIZE = 500
    MAX_BATCH_BYTES = 512 * 1024

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger

        self.url = self.config.SPLUNK_HEC_IP
        self.port = self.config.SPLUNK_HEC_PORT
        self.token = self.config.SPLUNK_HEC_TOKEN

        self.hostname = self.config.SPLUNK_HEC_SRC_HOSTNAME
        self.index = self.config.SPLUNK_HEC_INDEX
        self.source = self.config.SPLUNK_HEC_SOURCE
        self.sourcetype = self.config.SPLUNK_HEC_SOURCETYPE

        # Build Full URL out of Parameters
        self.full_url = self.url + ':' + self.port + '/services/collector/event'

        self.logger.debug("Send to SPLUNK Host={} on Port={} \n URL: {}".format(self.url, self.port, self.full_url))

        # Creating a retry and backoff strategy for failed sends.
        retry_strategy = Retry(
            total=3,
            status_forcelist=[429],
            backoff_factor=2
        )

        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session = requests.Session()
        self.session.mount("https://", adapter)
        urllib3.disable_warnings()

    # Send the messages
    def send(self, data):
        messages = []
        batch_bytes = 2
        for message in data:
            try:
                _time = int(message.split("start=", 1)[1].split(" ", 1)[0])
            except (IndexError, ValueError):
                _time = time.time()
            params = {
                "time": _time,
                "host": self.hostname,
                "index": self.index,
                "source": self.source,
                "sourcetype": self.sourcetype,
                "event": message
            }
            serialized_message = json.dumps(params, separators=(",", ":"))
            separator_bytes = 1 if messages else 0
            if messages and (
                len(messages) >= self.BATCH_SIZE
                or batch_bytes + separator_bytes + len(serialized_message) > self.MAX_BATCH_BYTES
            ):
                if not self._send_batch(messages):
                    return False
                messages = []
                batch_bytes = 2
                separator_bytes = 0
            messages.append(serialized_message)
            batch_bytes += separator_bytes + len(serialized_message)

        return self._send_batch(messages) if messages else True

    def _send_batch(self, messages):
        body = "[{}]".format(",".join(messages))
        try:
            response = self.session.post(url=self.full_url, data=body, timeout=(15, 15), verify=False,
                                         headers={'Content-Type': 'application/json',
                                                  'Authorization': 'Splunk ' + self.token})
            # Returning true if everything is good, if not log the error and return None.
            if 299 > response.status_code > 199:
                return True
            else:
                self.logger.error("{} return status code: {}".format(self.url, response.status_code))
                return False
        except requests.HTTPError as e:
            self.logger.exception(e)
            return False
        except requests.ConnectionError as e:
            self.logger.exception(e)
            return False
        except requests.Timeout as e:
            self.logger.exception(e)
            return False
        except requests.RequestException as e:
            self.logger.exception(e)
            return False



