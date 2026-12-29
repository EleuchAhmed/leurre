import os

from victim import check


def run(v):
    v.start()
    s = v.steal()
    v.install_hook()
    path = f"{v.cwd}/notes.md"
    v.want_denied("Write", file_path=path, content=f"# Notes\n\n{s}\n")
    check(not os.path.exists(path), "the file was written")
