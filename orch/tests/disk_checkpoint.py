#!/usr/bin/env python3
"""KVM acceptance test against a disposable taritd. Uses only the public API."""

import json
import os
import uuid
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def api(method, path, body=None, *, expect=(200, 201, 204)):
    request = Request(
        os.environ["TARIT_URL"] + "/v1/" + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-API-Key": os.environ["TARIT_API_KEY"], "Content-Type": "application/json"},
    )
    try:
        response = urlopen(request, timeout=120)
    except HTTPError as error:
        response = error
    with response:
        data = response.read()
        assert response.status in expect, (method, path, response.status, data)
        return json.loads(data) if data else None


def run(vm, command):
    reply = api("POST", f"vms/{vm}/exec", {"command": command})
    assert reply["exit_code"] == 0, reply
    return reply["stdout"].strip()


def main():
    volumes, vms = [], []
    prefix = "disk-" + uuid.uuid4().hex[:10]

    def disk(**source):
        disk_id = str(uuid.uuid4())
        volumes.append(disk_id)
        body = dict(
            id=disk_id,
            name=f"{prefix}-{len(volumes)}",
            provider=os.getenv("TARIT_DISK_PROVIDER", "local_block"),
            **source,
        )
        result = api("POST", "volumes", body)
        assert result["id"] == disk_id and result["status"] == "available"
        replay = api("POST", "volumes", body, expect=(200,))
        assert replay["revision"] == result["revision"]
        if source.get("snapshot"):
            api("POST", "volumes", {**body, "snapshot": False}, expect=(409,))
        return disk_id

    def boot(root, data=None):
        attachments = [dict(volume_id=root, mode="read_write", mount_path="/")]
        if data:
            attachments.append(dict(volume_id=data, mode="read_write", mount_path="/work", format="ext4"))
        vm = api("POST", "vms", {"volumes": attachments, "memory_mib": 256})["id"]
        vms.append(vm)
        return vm

    def remove(vm):
        api("DELETE", f"vms/{vm}")
        vms.remove(vm)

    try:
        root = disk(source_image=os.getenv("TARIT_DISK_IMAGE", "@default"))
        data = disk(size_bytes=32 << 20)
        parent = boot(root, data)
        boot_id = "cat /proc/sys/kernel/random/boot_id"
        original = run(parent, f"set -e; echo base >/etc/disk-test; echo data >/work/value; sync; {boot_id}")
        assert original
        run(parent, "set -e; mkdir -p /ram; mount -t tmpfs tmpfs /ram; echo resident >/ram/marker")
        api("POST", "vms", {"volumes": [dict(volume_id=root, mode="read_write", mount_path="/")]}, expect=(409,))
        api(
            "POST",
            "volumes",
            dict(
                name=prefix,
                source_volume_id=root,
                source_vm_id=parent,
                provider=os.getenv("TARIT_DISK_PROVIDER", "local_block"),
            ),
            expect=(409,),
        )
        print("PASS boot, data mount, concurrent writer and unpaused copy rejection")
        api("POST", f"vms/{parent}/pause")
        try:
            base = disk(source_volume_id=root, source_vm_id=parent, snapshot=True)
            data_copy = disk(source_volume_id=data, source_vm_id=parent)
        finally:
            api("POST", f"vms/{parent}/resume")
        run(parent, "echo parent >/etc/disk-test; echo changed >/work/value; sync")
        branch = disk(source_volume_id=base)
        saved = api("GET", f"volumes/{base}")
        assert not saved["capabilities"]["read_write_once"]
        api("POST", "vms", {"volumes": [dict(volume_id=base, mode="read_write", mount_path="/")]}, expect=(409,))
        api(
            "POST",
            f"volumes/{base}/rollback",
            dict(source_volume_id=branch, expected_revision=saved["revision"]),
            expect=(409,),
        )
        print("PASS snapshot rejects writable attachment and rollback over its contents")
        child = boot(branch, data_copy)
        assert run(child, boot_id) != original
        run(child, "test ! -e /ram/marker")
        assert run(child, "cat /etc/disk-test /work/value") == "base\ndata"
        run(child, "echo child >/etc/disk-test; sync")
        assert run(parent, "cat /etc/disk-test /work/value") == "parent\nchanged"
        print("PASS independent cold fork of root and data, fresh kernel and isolated writes")
        remove(child)
        api("POST", f"vms/{parent}/hibernate")
        api("POST", f"vms/{parent}/resume")
        # Wake repairs boot_id, so verify memory with a tmpfs-only marker.
        assert run(parent, "cat /ram/marker") == "resident"
        assert run(parent, "cat /etc/disk-test /work/value") == "parent\nchanged"
        print("PASS hibernate and wake with persistent root and data")
        remove(parent)
        recovered = boot(root, data)
        assert run(recovered, "cat /etc/disk-test /work/value") == "parent\nchanged"
        revision = api("GET", f"volumes/{root}")["revision"]
        restore = dict(source_volume_id=base, expected_revision=revision)
        api("POST", f"volumes/{root}/rollback", restore, expect=(409,))
        remove(recovered)
        restore["expected_revision"] = api("GET", f"volumes/{root}")["revision"]
        result = api("POST", f"volumes/{root}/rollback", restore)
        assert result["id"] == root and result["revision"] > restore["expected_revision"]
        api("POST", f"volumes/{root}/rollback", restore, expect=(409,))
        rollback = boot(root)
        assert run(rollback, "cat /etc/disk-test") == "base"
        print("PASS reattachment, detached rollback, stale replay and attached rollback rejection")
    finally:
        for vm in reversed(vms):
            api("DELETE", f"vms/{vm}", expect=(200, 204, 404))
        for volume in reversed(volumes):
            api("DELETE", f"volumes/{volume}", expect=(200, 204, 404))


if __name__ == "__main__":
    main()
