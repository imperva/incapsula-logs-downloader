# Imperva Connector

> A Python script for downloading log files from Imperva CloudWAF

- [CHANGELOG](https://github.com/imperva/incapsula-logs-downloader/blob/master/CHANGELOG.md)  
- [DEPENDENCIES](#dependencies)
- [GETTING STARTED](#getting-started)  
- [EXECUTING THE SCRIPT](#executing-the-script)
- [RUNNING THE SCRIPT AS A SERVICE](#running-the-script-as-a-service)
	- [SysVinit](#sysvinit)
- [DOCKER](#docker)  
	- [Configuration](#configuration)  
	- [Encrypted Logs](#encrypted-logs)
- [DEVELOPMENT AND TESTS](#development-and-tests)

## Dependencies

> This script requires Python 3.11 or newer (the Docker image uses Python 3.15). Versions 3.8 and 3.9 are no longer supported; stay on release 2.4.x if you cannot upgrade.
The script has the following pythondependencies that may require additional installation modules, according to the operating system that is used.
# Note: the encryption libraries are not needed if decryption is not being used.

- **pycryptodome**
- **M2Crypto**

A requirements.txt file is included in the script directory, so that the following can be used to install requirements and dependencies:

```
pip install -r requirements.txt
```

## Getting Started

- Create a local folder for holding the script configuration, this will be referred as **path_to_config_folder**
	- copy the Settings.Config file to this folder
	- Create a subfolder named **keys** under the **path_to_config_folder** folder 
	- In the keys subfolder, create a subfolder with a single digit name. This digit should specify whether this is the first encryption key uploaded (1), the second (2) or so on
	- Inside that folder, save the private key with the name **Private.key**:

## Executing The Script

An example for calling the script is below:

```
python LogsDownloader.py \
  -c path_to_config_folder \
  -l path_to_system_logs_folder \
  -v system_logs_level
```

- The **-c** and **-l** and **–v** parameters are optional
- The default value for **path_to_config_folder** is **/etc/incapsula/logs/config**
- The default value for **path_to_system_logs_folder** is **/var/log/incapsula/logsDownloader/**
- The default value for **system_logs_level** is **info**
- The **path_to_system_logs_folder** is the folder where the script output log file is stored. **NOTE**: This is for the script output only. The location to store the CloudWAF logs is defined in the Settings.Config file or IMPERVA_INCOMING_DIR, IMPERVA_PROCESS_DIR, and IMPERVA_ARCHIVE_DIR environment variable.
- The **system_logs_level** configuration parameter holds the logging level for the script output log. The supported levels are **info**, **debug** and **error**
- You can run **`LogsDownloader.py -h`** to get help

## Running The Script As A Service

### SysVinit
You can run the script as a service on Linux systems by using the configuration file - **linux_service_configuration/incapsulaLogs.conf**

You should modify the following parameters in the configuration file according to your environment:
1. **`$USER$`** - The user that will execute the script
2. **`$GROUP$`** - The group name that will execute the script
3. **`$PYTHON_SCRIPT$`** - The path to the **`LogsDownloader.py`** file, followed by the parameters for execution of the script

On your system, copy the **incapsulaLogs.conf** file and place it under the **/etc/init/** directory
```
sudo cp incapsulaLogs.conf /etc/init/incapsulaLogs.conf
sudo initctl reload-configuration
sudo ln -s /etc/init/incapsulaLogs.conf /etc/init.d/incapsulaLogs
sudo service incapsulaLogs start
```

You can use `start/stop/status` as any other Linux service

## Docker

A dockerfile is provided to build your own image locally. At this time, a dockerhub image is not available.

### Configuration

The connector script will look for the following environment variables, and fall back to the configuration file if the environment variable is not set:

* IMPERVA_API_KEY (required) - API creds that are found on your account page: https://management.service.imperva.com/my/web-logs/settings?caid=XXXXXX  
* IMPERVA_API_ID (required) - API creds that are found on your account page: https://management.service.imperva.com/my/web-logs/settings?caid=XXXXXX
* IMPERVA_API_URL (required) - URL config found on your account page: https://management.service.imperva.com/my/web-logs/settings?caid=XXXXXX
* IMPERVA_INCOMING_DIR (optional) - Directory to download logs temporally and then move to process directory. 
  * Default: current working directory/incoming
* IMPERVA_PROCESS_DIR (optional) - Directory to move downloaded files into for processing; i.e. send to SIEM via HTTP, SYSLOG or Splunk Forwarder.
  * Default: current working directory/process
* IMPERVA_ARCHIVE_DIR (optional) - Directory to archive processed and compressed logs. 
  * Default: current working directory/archive
  * #### NOTE: If IMPERVA_ARCHIVE_DIR is left empty, the logs will be deleted after sending.
* IMPERVA_USE_PROXY (optional) - Use a proxy with "YES". 
  * Default: "NO"
* IMPERVA_PROXY_SERVER (optional) - Use proxy IP address, ex: "192.168.1.19" No default
* IMPERVA_USE_CUSTOM_CA_FILE (optional) - Use a CA certificate for proxy with "YES". 
  * Default: "NO"
* IMPERVA_CUSTOM_CA_FILE (optional, see note below) - Full path to CA certificate, Example: 
  * "/usr/ssl/certs/ca_cert.pem". No default
* IMPERVA_SYSLOG_ENABLE (optional) - Send to syslog with "YES". 
  * Default: "NO"
* IMPERVA_SYSLOG_ADDRESS (optional) - Use syslog server IP address, Example: 
  * "192.168.1.19" No default
* IMPERVA_SYSLOG_PORT (optional) - Use syslog server port, Example: 
  * "514" No default
* IMPERVA_SYSLOG_PROTO (optional) - Use TCP protocol with syslog server, Example: 
  * "TCP" Default: "UDP"
* IMPERVA_SYSLOG_SECURE (optional) - Use TCP/TLS protocol with syslog server with "YES". 
  * Default: "NO"
* IMPERVA_SPLUNK_HEC (optional) - Send to Splunk via HAC with "YES". 
  * Default: "NO"
* IMPERVA_SPLUNK_HEC_IP (optional) - Use splunk server address, IP address or FQDN, Example:
  * "https://192.168.1.19" or "https://http-inputs-unique-host.splunkcloud.com" No default
* IMPERVA_SPLUNK_HEC_PORT (optional) - Use splunk server port, Example: 
  * "8088" No default
* IMPERVA_SPLUNK_HEC_TOKEN (optional) - Use splunk server token, Example: 
  * "B5A79AAD-D822-46CC-80D1-819F80D7BFB0" No default
* IMPERVA_SPLUNK_HEC_SRC_HOSTNAME (optional) - Use to statically assign the hostname where the message was sent from.
* IMPERVA_SPLUNK_HEC_INDEX (optional) - Use to statically assign the splunk index. 
  * Default "imperva" - the Imperva CWAF Dashboard requires this.
* IMPERVA_SPLUNK_HEC_SOURCE (optional) - Use to statically assign the splunk source else splunk will assign the defined index in the HEC config.
* IMPERVA_SPLUNK_HEC_SOURCETYPE (optional) - Use to statically assign the splunk source_type. 
  * Default "imperva:cef" - the Imperva CWAF Dashboard requires this.
* IMPERVA_DOWNLOAD_WORKERS (optional) - Number of files downloaded at the same time, 1 to 16. Default 4. Set it to 1 to download one file after another, in index order. (2.4.1 started the next file after waiting 15 s even when the previous was still running.)
  * Raise it when the script falls behind the log production rate (each file is mostly network time). The server rate-limits requests per configuration and per IP, so increase gradually from the default of 4, for example to 8, and watch the "Pass finished" log line for the files-per-hour figure and any rate_limited counts.
  * With more than one worker (the default), files can finish and arrive in the process directory out of index order. Use 1 if your consumer needs index order.
  * Forwarding to syslog or Splunk is not parallel. If it is slower than the download, files accumulate in the process directory.
  * An HTTP 429 response pauses all workers for its `Retry-After` seconds (between 1 and 60), or for a short backoff when the header is missing.
* IMPERVA_DOWNLOAD_GIVE_UP_SECONDS (optional) - Seconds a file that keeps failing temporarily (timeouts, connection errors, server errors, empty responses) is retried before it is set aside, default 300. A file that is not found (HTTP 404) or cannot be decrypted is set aside at once, and an authorization failure (HTTP 401) ends the pass. A set-aside file is skipped by later passes for the same number of seconds and then tried again. A file is only set aside after the retry time when other files kept downloading successfully meanwhile; if nothing succeeds the script keeps retrying, and ends the pass after twice this time without any success so the index is refreshed.
* IMPERVA_DOWNLOAD_REFRESH_EVERY (optional) - Number of files handled before `logs.index` is read again, default 1000. A long backlog is therefore worked from a fresh index.

#### Operating notes for the download settings
* The settings in effect are logged once at start-up, for example `Download settings: workers=4 give_up_seconds=300 refresh_every=1000`. Leave `IMPERVA_DOWNLOAD_WORKERS` unset to use the default of 4.
* Each worker makes one request at a time, so 4 workers means at most 4 requests in flight. Raise the value only when the pass summary shows the script falling behind (`files_per_hour` below the rate your account produces logs) and `retries` shows no `rate_limited`.
* Each pass logs one summary line, for example `Pass finished: completed=88 given_up=0 abandoned=0 aborted=False stopped=False stalled=False unrecorded=0 seconds=11.9 files_per_hour=26698 causes=[] retries=[]`. `causes` counts files set aside by cause (`not_found`, `decrypt`, `server_error`, `connection`, `empty_body`, `save`, `unauthorized`, `unexpected`); `retries` counts retries by cause (including `rate_limited`); `unrecorded` counts files saved but not written to `complete.log`; `stalled` means nothing succeeded for twice the give-up time and the pass ended to read a fresh index.
* Run one copy of the script per configuration folder. A second copy on the same folders removes the first copy's temporary files and downloads the same files again.
* Stopping with SIGTERM or SIGINT finishes downloads already running for up to 8 seconds and then exits; files still running are downloaded again at the next start. Give `docker stop` at least 10 seconds (the default).
* Details of the design, the failure rules and the limits of the sender are in [docs/parallel-download-design.md](docs/parallel-download-design.md).

> Note - In order to use a custom CA file, you will need to either build a docker image with the file embedded, or mount a persistent data volume to the image and provide the full path to the file as this variable value.

### Encrypted Logs
	
The recommended method would be to mount a persistent data volume at /etc/incapsula/logs/config/keys that contains numbered subfolders with key files as detailed in [Preparations for using the script](#preparations-for-using-the-script).

You can also use the dockerfile in this repo to build the image with your keys baked in.

## Development and Tests

- Use Python 3.11 or newer. Install the tools with `pip install -r requirements-dev.txt` (M2Crypto needs `swig` and the OpenSSL development headers to build).
- Run the tests with `python -m pytest`. The suite starts a scripted local HTTP server, a proxy and TLS and syslog receivers, and in `tests/e2e/` the real script as a subprocess. It does not call any Imperva service. The tests are grouped as `tests/unit/` (single classes), `tests/integration/` (against local fake servers and receivers), `tests/e2e/` (real processes, signals, the full pipeline and the soak test) and `tests/support/` (fake server, proxy, receivers, helpers).
- Run the large-backlog test with `python -m pytest -m soak`.
- Lint with `ruff check .` (configuration in `ruff.toml`).
- `scripts/docker-smoke.sh` builds the image and checks that `docker stop` shuts the container down cleanly.
- Every change needs tests, including failure paths. Do not add comments to code; rename or extract instead.
- Design notes are in [docs/parallel-download-design.md](docs/parallel-download-design.md).
