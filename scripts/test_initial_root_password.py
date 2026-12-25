#!/usr/bin/env python3
"""Verify the initial root password of fresh and existing data directories."""
import argparse
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time

import pymysql

GENERATED = re.compile(r"generated initial password for root@localhost: ([0-9a-f]{48})$", re.MULTILINE)


def accepts(port, password):
    try:
        pymysql.connect(host="127.0.0.1", port=port, user="root", password=password,
                        ssl={"check_hostname": False}, connect_timeout=5).close()
        return True
    except pymysql.err.OperationalError as error:
        if error.args[0] == 1045:
            return False
        raise


def session(binary, root, name, data, checks, password=None):
    """Start on `data`, run checks(port, generated passwords), then stop."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {key: value for key, value in os.environ.items() if not key.startswith("WB_")}
    env["WB_MEMORY_TARGET"] = "512M"
    if password is not None:
        env["WB_ROOT_PASSWORD"] = password
    log = root / f"{name}.log"
    with log.open("wb") as output:
        server = subprocess.Popen([str(binary), "--host", "127.0.0.1", "--port", str(port),
                                   "--data-dir", str(data)], env=env, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 90
            while True:
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"{name} did not start:\n{log.read_text()}")
                try:
                    # Wrong credentials still prove that SQL connections are served.
                    accepts(port, "readiness-probe")
                    break
                except (pymysql.Error, OSError):
                    time.sleep(0.1)
            checks(port, GENERATED.findall(log.read_text()))
        finally:
            server.send_signal(signal.SIGINT)
            try:
                server.wait(timeout=60)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="wb-root-password-") as temporary:
        root = Path(temporary)
        seen = []

        def fresh(port, generated):
            assert len(generated) == 1, generated
            assert accepts(port, generated[0])
            assert not accepts(port, "root")
            seen.append(generated[0])

        def restarted(port, generated):
            assert generated == [], "an existing directory must not announce a password"
            assert accepts(port, seen[0])

        def configured(port, generated):
            assert generated == []
            assert accepts(port, "chosen-password")
            assert not accepts(port, "root")

        session(binary, root, "fresh", root / "a", fresh)
        session(binary, root, "restarted", root / "a", restarted)
        session(binary, root, "ignored", root / "a", restarted, password="does-not-reset")
        session(binary, root, "second", root / "b", fresh)
        assert seen[0] != seen[1]
        session(binary, root, "configured", root / "c", configured, password="chosen-password")
    print("initial root password checks passed")


if __name__ == "__main__":
    main()
