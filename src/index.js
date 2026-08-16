import { createHash, sign, verify } from "node:crypto";

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function unsignedPlan(plan) {
  const { signature, ...body } = plan;
  return body;
}

export function createSignedPlan({ id, taskType, input, issuedAt, expiresAt, nonce }, privateKey) {
  const plan = {
    version: "pocket-local-plan-v1",
    id,
    taskType,
    input,
    inputSha256: sha256(Buffer.from(canonicalJson(input))),
    issuedAt,
    expiresAt,
    nonce,
  };
  const signature = sign(null, Buffer.from(canonicalJson(plan)), privateKey).toString("base64url");
  return { ...plan, signature };
}

export function verifyPlan(plan, publicKey, { now = Date.now(), maxInputBytes = 262_144 } = {}) {
  if (!plan || plan.version !== "pocket-local-plan-v1") throw new Error("unsupported_plan_version");
  if (!Number.isSafeInteger(plan.issuedAt) || !Number.isSafeInteger(plan.expiresAt)) throw new Error("invalid_plan_time");
  if (plan.issuedAt > now + 60_000 || plan.expiresAt < now || plan.expiresAt - plan.issuedAt > 300_000) {
    throw new Error("plan_expired_or_out_of_window");
  }
  const inputBytes = Buffer.byteLength(canonicalJson(plan.input));
  if (inputBytes > maxInputBytes) throw new Error("plan_input_too_large");
  if (sha256(Buffer.from(canonicalJson(plan.input))) !== plan.inputSha256) throw new Error("plan_input_digest_mismatch");
  const valid = verify(
    null,
    Buffer.from(canonicalJson(unsignedPlan(plan))),
    publicKey,
    Buffer.from(plan.signature ?? "", "base64url"),
  );
  if (!valid) throw new Error("invalid_plan_signature");
  return true;
}

export class ReplayGuard {
  #seen = new Map();

  accept(nonce, expiresAt, now = Date.now()) {
    for (const [key, expiry] of this.#seen) if (expiry < now) this.#seen.delete(key);
    if (typeof nonce !== "string" || nonce.length < 16 || this.#seen.has(nonce)) return false;
    this.#seen.set(nonce, expiresAt);
    return true;
  }
}

export class LocalPlanExecutor {
  constructor({ publicKey, handlers, replayGuard = new ReplayGuard(), maxResultBytes = 262_144 }) {
    if (!publicKey) throw new TypeError("publicKey is required");
    this.publicKey = publicKey;
    this.handlers = new Map(Object.entries(handlers ?? {}));
    this.replayGuard = replayGuard;
    this.maxResultBytes = maxResultBytes;
  }

  async execute(plan, { now = Date.now() } = {}) {
    verifyPlan(plan, this.publicKey, { now });
    if (!this.replayGuard.accept(plan.nonce, plan.expiresAt, now)) throw new Error("plan_replay_rejected");
    const handler = this.handlers.get(plan.taskType);
    if (!handler) throw new Error("task_type_not_allowlisted");
    const output = await handler(plan.input);
    const encoded = canonicalJson(output);
    if (Buffer.byteLength(encoded) > this.maxResultBytes) throw new Error("result_too_large");
    return {
      version: "pocket-local-result-v1",
      planId: plan.id,
      taskType: plan.taskType,
      inputSha256: plan.inputSha256,
      output,
      outputSha256: sha256(Buffer.from(encoded)),
      completedAt: Date.now(),
      provenance: "local-execution",
    };
  }
}

export class OutboundWorker {
  constructor({ receivePlan, sendResult, executor }) {
    if (![receivePlan, sendResult].every((fn) => typeof fn === "function")) throw new TypeError("transport functions are required");
    this.receivePlan = receivePlan;
    this.sendResult = sendResult;
    this.executor = executor;
  }

  async tick() {
    const plan = await this.receivePlan();
    if (!plan) return { state: "idle" };
    const result = await this.executor.execute(plan);
    await this.sendResult(result);
    return { state: "completed", planId: plan.id, outputSha256: result.outputSha256 };
  }
}

