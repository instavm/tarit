"""Run against a disposable taritd with TARIT_URL and TARIT_API_KEY set."""

import asyncio
import os
from uuid import uuid4

from tarit_sdk.sandbox import AsyncSandbox, Sandbox, Started


async def reconnect(vm_id: str, expected: bytes) -> None:
    async with await AsyncSandbox.connect(vm_id) as connected:
        assert await connected.files.read("/work/data") == expected
        assert (await connected.run('printf %s "$TAG"')).stdout == "kept"


def main() -> None:
    labels = {"run": str(uuid4())}
    data = os.urandom(256 * 1024)
    with Sandbox.create(memory_mib=256, vcpus=1, labels=labels, env={"TAG": "kept"}) as vm:
        assert [entry.id for entry in Sandbox.find(labels)] == [vm.id]
        assert vm.run(["printf", "%s", "a b"]).stdout == "a b"
        assert vm.run("exit 7").exit_code == 7
        assert vm.files.write("/work/data", data, parents=True) == len(data)
        assert vm.files.read("/work/data", offset=90, length=20) == data[90:110]
        process = vm.start("printf background")
        assert process.wait(timeout=10).exit_code == 0
        assert process.output().stdout == "background"
        process.remove()
        stream = vm.stream("sleep 60")
        try:
            assert isinstance(next(stream), Started)
        finally:
            stream.close()
        checkpoint = vm.checkpoint("before")
        try:
            vm.files.write("/work/data", "different")
            assert vm.rollback(checkpoint).id == vm.id
            assert vm.files.read("/work/data") == data
            with vm.fork() as child:
                assert child.files.read("/work/data") == data
                child.files.write("/work/data", "child")
                assert vm.files.read("/work/data") == data
            with Sandbox.restore(checkpoint) as restored:
                assert restored.files.read("/work/data") == data
            assert vm.hibernate().status == "hibernated"
            asyncio.run(reconnect(str(vm.id), data))
            assert vm.info().status == "running"
        finally:
            vm.delete_checkpoint(checkpoint)
    assert Sandbox.find(labels) == []
    print("PYTHON_SANDBOX_PASS")


if __name__ == "__main__":
    main()
