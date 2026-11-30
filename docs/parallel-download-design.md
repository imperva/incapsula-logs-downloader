# Parallel download design (release 3.0.0)

## Problem
2.4.1 is effectively serial: `start_log_processing` submits a file and waits for it (`res.wait(15)`); only a file slower than 15 s lets the next one start while it keeps running. A customer fetching about 800 files an hour against about 2,090 produced falls behind without bound, and files expire before they are fetched.

Local measurements (Python 3.15 container, 100k-name index, one run, indicative): decrypting an encrypted file is about 36 ms (mostly parsing the private key; plain files skip it), write and rename about 43 ms, `complete.log` rewrite about 64 ms, list scans about 65 s per pass against 10 ms with sets. Per-file time is dominated by the network, so overlapping downloads is the lever. A separate decrypt stage is not needed. Decrypting holds the GIL, so threads do not speed it up; one process can decrypt about 27 files a second, far above what the network allows.

## Download model
- Sliding window: at most `IMPERVA_DOWNLOAD_WORKERS` downloads in flight. When one finishes, the next name in index order starts.
- Each worker does download, decrypt and atomic save, and returns an immutable `DownloadOutcome`. Workers never raise, never return `None`, and never touch shared state.
- One coordinator thread owns the downloaded set and `complete.log`. No locks and no pool callbacks.
- `IMPERVA_DOWNLOAD_WORKERS`: default 4, maximum 16, invalid values fail at startup. A value of 1 downloads files one after another, first attempts in index order (a file that fails is retried later while the next files continue), and produces the same files as 2.4.1. The documented differences are the fixes listed in the CHANGELOG, a retry queue instead of waiting 15 s, and the hold described below.
- `logs.index` is refreshed every N files so a long pass does not work from an old list.

## Failure handling
- A failed file goes to a retry queue with backoff. Workers take the next file meanwhile.
- A file is given up for the current pass only when both hold: 300 s have passed since its first attempt, and at least one other file completed successfully after that first attempt began. Otherwise it keeps retrying and a warning is logged.
- Given-up files are not marked complete. They are skipped by later passes for `IMPERVA_DOWNLOAD_GIVE_UP_SECONDS` and then tried again, so a permanently failing file does not hold up every pass. Failures and retries are counted by cause in the per-pass summary line.
- 429: shared submission pause that all workers obey. `Retry-After` in seconds is honoured between 1 s and 60 s; a missing or HTTP-date value falls back to jittered exponential backoff. A burst of simultaneous 429s counts as one escalation. The paused time does not count against the 300 s.
- 401: stop the pass and wait 5 seconds before the next one.
- 404 for a listed name and decrypt failures: the file is set aside at once (no retries) and skipped by later passes for the give-up time.
- A file that keeps answering 429 is never set aside by the 300 s rule (the shared pause is not counted); if nothing else succeeds the pass ends after twice the give-up time.

## State and delivery
- A name is recorded complete only after the atomic replace into the process directory and the directory is flushed. If the record cannot be written the pass ends, running downloads are still collected, and the name is held; the file stays in the process directory and a later pass may fetch it again.
- `complete.log` is append-only, newline-terminated, and loaded tolerantly (blank, partial and non-numeric lines ignored). Pruning keeps only names that are both downloaded and still in the index.
- Decrypting with a wrong private key does not always fail inside the RSA step (OpenSSL 3 returns a random key instead of an error). Such a file still fails, because the result is not valid text, and it is reported as a `decrypt` failure.
- Delivery into the process directory is effectively once per name: a name is recorded only after its file is in place. A crash between the rename and the record can fetch one file again. Downstream stays at-least-once: a crash between sending and recording can resend a file.

## Compatibility
- Python 3.11 or newer, dependencies at their latest audited versions, Docker base `python:3.15`. Dropping Python 3.8 and 3.9 is a breaking change and is called out in the CHANGELOG and README.
- No existing setting is renamed. `complete.log` keeps its bare numeric format, so rolling back to 2.4.1 is data-compatible.
- Rollback knob: `IMPERVA_DOWNLOAD_WORKERS=1` restores one download at a time in index order. The default of 4 changes the arrival order of files in the process directory for existing installs. The correctness fixes and dependency upgrades are not reversible by the knob.

## Module map (`script/`)
| Layer | Modules |
|---|---|
| Entry point and settings | `LogsDownloader.py` (loop, passes, signals), `Config.py` (reads the settings file and environment), `DownloadSettings.py` (validated, immutable settings) |
| Download pipeline | `DownloadCoordinator.py` (sliding window, retry queue, stall rule), `DownloadTask.py` (one file: fetch, decrypt, save), `FileDownloader.py` (HTTP client, proxy and CA handling), `LogDecryptor.py`, `LogFileSaver.py` |
| Results and errors | `DownloadOutcome.py` (outcome and failure causes), `PassResult.py` (per-pass result and summary line), `DownloadErrors.py` |
| Policies | `RetryPolicy.py` (backoff, give-up and stall rules), `ThrottleGate.py` (shared 429 pause), `GivenUpLedger.py` (files set aside), `Clock.py` |
| State and files | `CompleteLog.py` (what is downloaded), `AtomicFile.py` (safe writes), `LogName.py` (name validation and counters), `LogsFileIndex.py` (`logs.index`) |
| Sender (unchanged apart from the TLS fixes) | `HandlingLogs.py`, `SyslogClient.py`, `SyslogClientCustom.py`, `SyslogSocket.py`, `HttpClient.py` |

Dependencies point inward: the policies and result types know nothing about HTTP or the file system, the coordinator only knows a task callable and a clock, and only `FileDownloader`, `LogFileSaver`, `AtomicFile`, `LogDecryptor` and the sender touch the network and disk.

## Out of scope for this release
- Sender parallelism (shared syslog and HEC state).
- Backpressure on the process directory.
- A guard against two copies running on the same folders.

## Limits of the sender (`HandlingLogs.py`, unchanged)
- Files are sent one at a time in `os.listdir` order, not index order.
- A send that fails is retried forever and blocks later files.
- The custom syslog formatter appends its extra fields after the message's own newline, so each event is delivered as two lines.
- A send that takes longer than 15 s lets the next file start, and a file still in the process directory can be listed and sent again.
- Archiving or deleting happens after the send, so a crash in between can send a file twice.
- If it is slower than the download, files accumulate in the process directory.

## Verification record
- Unit and integration tests against a scripted local HTTP server, and real-process tests that stop the script with SIGTERM, SIGINT and SIGKILL and restart it (`tests/`). Run on Python 3.11, 3.12, 3.13, 3.14 and 3.15.
- Stage run (HTTPS, real service, 88 plain CEF files): all files downloaded with 4 workers, `docker stop` finished in 4 s with exit code 0. A final run on the 3.0.0 image with no worker setting used the default of 4 (logged at start-up), completed all 88 files in 11.4 s and stopped in 1 s with exit code 0.
- Timing against stage, same index, interleaved, median of three runs: 2.4.1 scripts 48.6 s, new code with 1 worker 48.2 s, 4 workers 12.3 s, 8 workers 6.7 s. Stage latency is about 0.5 s per file; a slower network gains more from parallel downloads.
- Also covered by tests against local receivers: syslog over UDP, TCP and TLS (plain and custom formatter, including a 6,000 event payload), Splunk HEC, the full path download, process folder, syslog and archive with exactly-once delivery of every event (plain and TLS), encrypted files with 4 workers and 8 concurrent decrypting threads, TLS certificate verification with and without a custom CA, plain and CONNECT proxies, a file-size limit that makes every save fail, and a 3,000 file backlog over many index refreshes with 16 workers (`-m soak`).
- Not verified: encrypted files from the real service, 429 behaviour of the real service, a very large backlog, a real proxy, a collector that verifies the client side, Windows.
- Changing the order of a large backlog (oldest first stays the default).

## Tests
- `requirements-dev.txt`, run with `python -m pytest`. Tests are grouped as `tests/unit/`, `tests/integration/`, `tests/e2e/` and `tests/support/` (fakes and helpers).
- `tests/fake_server.py` is a scripted HTTP server covering 200, 404, 401, 429, 5xx, slow, dropped and truncated responses, with request order, in-flight peak and connection counts.
- Characterization tests pin the behaviour that is kept. Each defect fixed in 3.0.0 has a regression test: shared response between threads, a failing file wedging the pool, false-complete pruning, empty body saved, stale temporary file marking a name complete, empty `complete.log` crash, malformed index names.
- Real-process tests start the script, stop it with SIGTERM, SIGINT and SIGKILL mid-download, restart it and check nothing is lost, repeated or corrupted. A large-index soak test is not part of this release.
