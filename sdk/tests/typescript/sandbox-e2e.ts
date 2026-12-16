// Run against a disposable taritd with TARIT_URL and TARIT_API_KEY set.
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { Sandbox } from "../../typescript/src/index.js";

async function main(): Promise<void> {
  const labels = { run: randomUUID() };
  const data = new Uint8Array(randomBytes(256 * 1024));
  const vm = await Sandbox.create({ memoryMib: 256, vcpus: 1, labels, env: { TAG: "kept" } });
  try {
    assert.deepEqual((await Sandbox.find(labels)).map((entry) => entry.id), [vm.id]);
    assert.equal((await vm.run(["printf", "%s", "a b"])).stdout, "a b");
    assert.equal((await vm.run("exit 7")).exitCode, 7);
    assert.equal(await vm.files.write("/work/data", data, { parents: true }), data.length);
    assert.deepEqual(await vm.files.read("/work/data", { offset: 90, length: 20 }), data.slice(90, 110));
    const job = await vm.start("printf background");
    assert.equal((await job.wait(10_000)).exitCode, 0);
    assert.equal((await job.output()).stdout, "background");
    await job.remove();
    for await (const event of vm.stream("sleep 60")) {
      assert.equal(event.type, "start");
      break;
    }
    const checkpoint = await vm.checkpoint("before");
    try {
      await vm.files.write("/work/data", "different");
      assert.equal((await vm.rollback(checkpoint)).id, vm.id);
      assert.deepEqual(await vm.files.read("/work/data"), data);
      const child = await vm.fork();
      try {
        assert.deepEqual(await child.files.read("/work/data"), data);
        await child.files.write("/work/data", "child");
        assert.deepEqual(await vm.files.read("/work/data"), data);
      } finally {
        await child.delete();
      }
      const restored = await Sandbox.restore(checkpoint);
      try {
        assert.deepEqual(await restored.files.read("/work/data"), data);
      } finally {
        await restored.delete();
      }
      assert.equal((await vm.hibernate()).status, "hibernated");
      const connected = await Sandbox.connect(vm.id);
      assert.deepEqual(await connected.files.read("/work/data"), data);
      assert.equal((await connected.run('printf %s "$TAG"')).stdout, "kept");
      assert.equal((await vm.info()).status, "running");
    } finally {
      await vm.deleteCheckpoint(checkpoint);
    }
  } finally {
    await vm.delete();
  }
  assert.deepEqual(await Sandbox.find(labels), []);
  console.log("TYPESCRIPT_SANDBOX_PASS");
}

void main();
