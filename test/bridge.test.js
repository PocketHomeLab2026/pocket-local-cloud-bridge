import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createSignedPlan, LocalPlanExecutor, OutboundWorker } from "../src/index.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");

function plan(taskType = "summarize") {
  const now = Date.now();
  return createSignedPlan({
    id: randomBytes(12).toString("hex"),
    taskType,
    input: { text: "local input" },
    issuedAt: now,
    expiresAt: now + 60_000,
    nonce: randomBytes(16).toString("hex"),
  }, privateKey);
}

test("a signed allowlisted plan executes and returns linked provenance", async () => {
  const executor = new LocalPlanExecutor({ publicKey, handlers: { summarize: ({ text }) => text.toUpperCase() } });
  const signed = plan();
  const result = await executor.execute(signed);
  assert.equal(result.planId, signed.id);
  assert.equal(result.output, "LOCAL INPUT");
  assert.equal(result.provenance, "local-execution");
});

test("tampering, replay, and unlisted task types are rejected", async () => {
  const executor = new LocalPlanExecutor({ publicKey, handlers: { summarize: (value) => value } });
  const signed = plan();
  await assert.rejects(() => executor.execute({ ...signed, input: { text: "changed" } }), /digest_mismatch/);
  await executor.execute(signed);
  await assert.rejects(() => executor.execute(signed), /replay/);
  await assert.rejects(() => executor.execute(plan("shell")), /not_allowlisted/);
});

test("the worker receives plans outbound and returns only the result envelope", async () => {
  const signed = plan();
  let sent;
  const worker = new OutboundWorker({
    receivePlan: async () => signed,
    sendResult: async (value) => { sent = value; },
    executor: new LocalPlanExecutor({ publicKey, handlers: { summarize: ({ text }) => text } }),
  });
  const state = await worker.tick();
  assert.equal(state.state, "completed");
  assert.equal(sent.planId, signed.id);
});

