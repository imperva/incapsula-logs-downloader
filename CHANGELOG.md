# CHANGELOG.md

## 3.0.0
Breaking:
- Python 3.11 or newer is required (Docker image: Python 3.15). Python 3.8 and 3.9 are no longer supported.

Features:
- Parallel downloads: `IMPERVA_DOWNLOAD_WORKERS` (default 4, maximum 16) keeps that many files downloading at once and starts the next as soon as one finishes. Set it to 1 to download one file after another in index order.
- Failed files are retried with backoff. A file is set aside only after `IMPERVA_DOWNLOAD_GIVE_UP_SECONDS` (default 300) and only when other files succeeded in the meantime; later passes skip it for the same number of seconds. `Retry-After` on HTTP 429 (1 to 60 seconds, otherwise a short backoff) pauses all downloads. An authorization failure ends the pass.
- `logs.index` is re-read every `IMPERVA_DOWNLOAD_REFRESH_EVERY` files (default 1000). A pass with no success for twice the give-up window ends so the index is refreshed.
- Each pass logs a summary line with counts by failure cause and files per hour.
- SIGTERM now shuts the downloader down gracefully, like SIGINT. The Docker image starts the script directly (exec form) so `docker stop` reaches it.
- A pass that cannot record a downloaded file in `complete.log` ends and waits instead of repeating at full speed; stale temporary files from an interrupted rewrite are removed at start-up; unusual characters in `complete.log` no longer stop start-up; the missed-index report is capped.
- Shutdown is bounded: downloads still running after 8 seconds are abandoned and fetched again at the next start.
- Names in `logs.index` that are not of the form `<digits>_<digits>.log` are ignored with a warning instead of stopping every pass.

Fixes:
- A response could be read or closed by another thread because it was stored in a module-level variable.
- A failure while decrypting or saving one file stopped the thread pool from completing any later file until restart.
- `complete.log` could list files that were never downloaded (when older names left the index), so they were skipped after a failure or restart. It now only keeps downloaded names that are still listed, is written atomically, appended with fsync, and a half-written last line is ignored.
- An empty response body was saved as a file and marked complete.
- A leftover temporary file made a name complete without the content. Files are now written to a unique temporary file, flushed to disk and renamed into the process directory.
- Rate-limit responses no longer make the HTTP client sleep inside the request.
- An empty `complete.log` no longer crashes the missed-index report.
- Regular expressions use raw strings (invalid escape sequences are an error in newer Python versions) and `datetime.utcnow()` is no longer used.

- TCP/TLS syslog (`IMPERVA_SYSLOG_SECURE=YES`, also with `IMPERVA_SYSLOG_CUSTOM=YES`) failed on Python 3.12 and newer because `ssl.wrap_socket` was removed. A TLS client context is used now; as before, the collector's certificate is not verified.
- Over TLS 1.3 the end of a large syslog payload could be lost while the send was reported as successful, because the socket was closed with unread data. Sockets are now closed gracefully, payloads are written with `sendall`, and syslog sockets time out after 30 seconds instead of waiting forever. A TLS send to an unreachable collector is reported as failed and retried instead of raising.

Upgrade notes:
- If you ran 2.4.1 and some listed files may have been skipped (compare the numbers in `complete.log` with the files in your process and archive folders), delete `complete.log` once to download the files still listed again (duplicates are possible).
- `LastKnownDownloadedFileId.txt` is not used and deleting it has no effect.
- Dependencies were updated to the latest releases (urllib3 2.8.0, requests 2.34.2, certifi, idna, M2Crypto 0.51.0, pycryptodome 4.6.0), which clears the known advisories reported by `pip-audit` for the previous pins.
- Behaviour change: files now download four at a time by default and can arrive in the process directory out of index order. Set `IMPERVA_DOWNLOAD_WORKERS=1` to keep one download at a time in index order.
- Rolling back to 2.4.1 is data compatible.

## 2.4.1
Features:
- added support for JSON content files

## 2.4.0
Features:
 - removing the download process from the main thread with async pools
 - added an incoming directory for initial download, now we download to incoming, move to process and finally to archive
 - LastKnownDownloadedFileId.txt has been removed and no longer used
## 2.3.0
Features:
 - converted syslog_handler to native sockets lb
 - converted splunk_handler to native requests lib
 - split log download and log upload/send threads
 - added processed logs archiver

## 2.2.0
Features:
  - enable syslog forwarding over TCP (removed loggerglue dependency)

## 2.1.0

Features:
  - update to urllib3 for working proxies

## 2.0.0

Features:
  - convert to Python3
  - update config parsing to pull environment variables first, and fall back to config file if environment variable doesn't exist
  - added requirements.txt for python pip dependencies