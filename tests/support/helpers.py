def completed_ids(workspace):
    path = workspace.config / "complete.log"
    return path.read_text().split() if path.exists() else []


def run_pass(downloader):
    downloader.logs_file_index.download()
    downloader.start_log_processing()


def file_body(name):
    return "content of {}\n".format(name).encode("utf-8")


def serve_files(server, names):
    server.serve_index(names)
    for name in names:
        server.serve_file(name, file_body(name))
