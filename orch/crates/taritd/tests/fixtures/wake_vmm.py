#!/usr/bin/env python3
"""VMM control peer for the share disconnect tests. The test drives each restore."""

import json
import socket
import struct
import sys
from pathlib import Path


def respond(request, socket_dir):
    if request["op"] == "restore":
        with socket.socket(socket.AF_UNIX) as barrier:
            barrier.settimeout(10)
            barrier.connect(str(socket_dir / "repair.sock"))
            if barrier.recv(1) == b"+":
                return {"status": "clone_repaired", "policy": request["repair"]}
        return {"status": "err", "msg": "injected restore failure"}
    if request["op"] == "exec":
        return {"status": "exec", "exit_code": 0, "stdout": request["command"],
                "stderr": "", "duration_ms": 1}
    assert request["op"] == "stop"
    return {"status": "ok"}


path = Path(sys.argv[sys.argv.index("--socket") + 1])
with socket.socket(socket.AF_UNIX) as listener:
    listener.bind(str(path))
    listener.listen()
    listener.settimeout(15)
    while True:
        connection, _ = listener.accept()
        with connection, connection.makefile("rb") as reader:
            length, = struct.unpack(">I", reader.read(4))
            request = json.loads(reader.read(length))
            reply = json.dumps(respond(request, path.parent)).encode()
            connection.sendall(struct.pack(">I", len(reply)) + reply)
            if request["op"] == "stop":
                break
