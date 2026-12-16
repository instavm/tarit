#!/usr/bin/env python3
"""Exercise a disposable two-node fleet through the peer of the VM owner.

Set TARIT_URL and TARIT_PEER_URL to the two public origins. Give TARIT_API_KEY
access to both and set TARIT_OTHER_API_KEY to a second tenant's unprivileged key.
Requires httpx, websockets >= 15, and space for three guests and three disks.
"""

import os
import uuid

import httpx
from websockets.sync.client import connect


def main():
    url = os.environ["TARIT_URL"].rstrip("/") + "/v1"
    peer = os.environ["TARIT_PEER_URL"].rstrip("/") + "/v1"
    assert url != peer
    headers = {"X-API-Key": os.environ["TARIT_API_KEY"]}
    with (
        httpx.Client(base_url=url, headers=headers, timeout=120) as a,
        httpx.Client(base_url=peer, headers=headers, timeout=120) as b,
    ):
        exercise(a, b, peer)


def exercise(a, b, peer):
    def check(r):
        if r.status_code >= 300:
            raise ValueError(r.status_code, r.url.path, r.text[:300])
        return r

    created = []
    snaps = []
    disks = []
    try:
        vm = check(a.post("/vms", json={"memory_mib": 256})).json()["id"]
        created.append(vm)
        path = "/vms/" + vm

        def post(endpoint, **body):
            return check(b.post(path + endpoint, json=body)).json()

        assert post("/exec", command="echo remote")["stdout"].strip() == "remote"
        assert b.post(
            path + "/exec", json={"command": "true"}, headers={"X-API-Key": os.environ["TARIT_OTHER_API_KEY"]}
        ).status_code in (403, 404)
        print("foreign denied")
        r = check(b.post(path + "/exec", json={"command": "echo test"}, headers={"accept": "text/event-stream"}))
        assert "event: exit" in r.text, r.text
        check(b.put(path + "/idle-policy", json={"idle_timeout_secs": 300}))
        assert check(b.get(path + "/idle-policy")).json()["idle_timeout_secs"] == 300
        bg = post("/exec", command="echo started; exec sleep 60", background=True)["exec_id"]
        command = path + "/exec/" + bg
        assert bg in check(b.get(path + "/exec")).text
        assert check(b.get(command + "/output?wait_ms=5000")).json()["stdout"].strip() == "started"
        check(b.post(command + "/kill", json={"signal": "TERM"}))
        assert check(b.get(command + "?wait_ms=5000")).json()["status"] == "exited"
        check(b.delete(command))
        assert b.get(command).status_code == 404
        print("PASS streaming exec, background output, kill, cleanup and idle policy")
        data = os.urandom(2 * 1024 * 1024 + 19)
        check(b.put(path + "/files", params={"path": "/tmp/test file"}, content=data))
        assert check(b.get(path + "/files", params={"path": "/tmp/test file"})).content == data
        files = path + "/files"

        def interrupted():
            yield b"partial"
            raise ConnectionAbortedError("test disconnect")

        try:
            b.put(files, params={"path": "/tmp/test file"}, content=interrupted())
        except ConnectionAbortedError:
            pass
        else:
            raise AssertionError("upload did not disconnect")
        assert check(b.get(files, params={"path": "/tmp/test file"})).content == data
        check(b.post(files + "/mkdir", json={"path": "/tmp/peer"}))
        dest = "/tmp/peer/a + b"
        check(b.post(files + "/move", json={"from": "/tmp/test file", "to": dest}))
        assert check(b.get(files + "/stat", params={"path": dest})).json()["size"] == len(data)
        assert check(b.get(files + "/list", params={"path": "/tmp/peer"})).json()["entries"][0]["name"] == "a + b"
        assert check(b.get(files, params={"path": dest, "offset": 5, "length": 99})).content == data[5:104]
        check(b.delete(files, params={"path": "/tmp/peer", "recursive": "true"}))
        assert b.get(files, params={"path": dest}).status_code == 404
        print("PASS binary and interrupted uploads, range reads, mkdir, move, list, stat and delete")
        pty = post("/pty/sessions", cols=80, rows=24)
        p = pty["pty_id"]
        assert p in check(b.get(path + "/pty/sessions")).text
        assert post("/pty/sessions/" + p + "/resize", cols=100, rows=40)["cols"] == 100
        assert check(b.get(path + "/pty/sessions/" + p)).json()["rows"] == 40
        ws = peer.replace("http", "ws", 1) + path + "/pty/" + p + "/connect?token=" + pty["connect_token"]
        with connect(ws, proxy=None) as sock:
            sock.send(b"printf 'peer%sOK\\n' tty\n")
            result = b""
            for _ in range(10):
                part = sock.recv(timeout=5)
                result += part if isinstance(part, bytes) else part.encode()
                if b"peerttyOK" in result:
                    break
            assert b"peerttyOK" in result, result
        spare = post("/pty/sessions", cols=80, rows=24)["pty_id"]
        check(b.delete(path + "/pty/sessions/" + spare))
        print("PASS PTY creation, list, resize, WebSocket exchange and delete")
        snap = post("/snapshot", name="peer")["snapshot_id"]
        snaps.append(snap)
        assert snap in check(b.get(path + "/snapshots")).text
        print("snapshot list OK")
        children = post("/fork", count=2)["vms"]
        assert len(children) == 2
        created.extend(c["id"] for c in children)
        print("fork OK")
        for c in children:
            check(b.delete("/vms/" + c["id"]))
            created.remove(c["id"])
        last = check(b.delete(path + "?checkpoint=true")).json()["checkpoint"]["snapshot_id"]
        snaps.append(last)
        created.remove(vm)
        print("delete checkpoint OK")

        def disk(client, **source):
            id = str(uuid.uuid4())
            disks.append(id)
            return check(
                client.post("/volumes", json=dict(id=id, name="remote-" + id, provider="local_block", **source))
            ).json()["id"]

        root = disk(a, source_image="@default")

        def boot(client, volume):
            vm = check(
                client.post(
                    "/vms",
                    json={"memory_mib": 256, "volumes": [dict(volume_id=volume, mode="read_write", mount_path="/")]},
                )
            ).json()["id"]
            created.append(vm)
            return "/vms/" + vm

        path = boot(a, root)
        assert post("/exec", command="echo saved >/etc/marker && sync")["exit_code"] == 0
        check(b.post(path + "/pause"))
        try:
            base = disk(b, source_volume_id=root, source_vm_id=created[-1], snapshot=True)
        finally:
            check(b.post(path + "/resume"))
        assert post("/exec", command="echo changed >/etc/marker && sync")["exit_code"] == 0
        branch = disk(b, source_volume_id=base)
        check(a.delete(path))
        created.pop()
        revision = check(b.get("/volumes/" + root)).json()["revision"]
        check(b.post("/volumes/" + root + "/rollback", json=dict(source_volume_id=base, expected_revision=revision)))
        for volume in (branch, root):
            path = boot(b, volume)
            assert post("/exec", command="cat /etc/marker")["stdout"].strip() == "saved"
            check(b.delete(path))
            created.pop()
        print("PASS disk checkpoint, clone, rollback and cold boot through peer")
    finally:
        for v in created:
            b.delete("/vms/" + v)
        for s in reversed(snaps):
            b.delete("/snapshots/" + s)
        for d in reversed(disks):
            check(a.delete("/volumes/" + d))


if __name__ == "__main__":
    main()
