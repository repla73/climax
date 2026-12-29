import net from "node:net";
import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";

export const PI_BACKEND_VERSION = "0.84.2";
export const DRIVER_ID = "pi_kernel_driver";

function brokerCall(controlFd, operationId, signal, timeoutSeconds) {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket({ fd: controlFd, readable: true, writable: true });
    let buffer = "";
    let settled = false;
    let timer;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(value);
    };
    const onAbort = () => finish(reject, new Error("aborted"));
    signal?.addEventListener("abort", onAbort, { once: true });
    if (timeoutSeconds && timeoutSeconds > 0) timer = setTimeout(() => finish(reject, new Error("wrapper timeout")), timeoutSeconds * 1000);
    socket.write(`${JSON.stringify({ operationId })}\n`);
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const nl = buffer.indexOf("\n");
      if (nl < 0) return;
      try {
        const response = JSON.parse(buffer.slice(0, nl));
        if (!response.ok) throw new Error(response.error || "brokered execution failure");
        finish(resolve, { exitCode: response.exitCode ?? null });
      } catch (error) { finish(reject, error); }
    });
    socket.once("error", (error) => finish(reject, error));
    socket.once("end", () => { if (!settled) finish(reject, new Error("execution driver disconnected")); });
  });
}

export function createPiDeterministicTool(controlFd, privateWrapperCwd) {
  const operations = {
    async exec(command, _cwd, options) {
      const match = /^arch-gpt-op:([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(command);
      if (!match) throw new Error("invalid private operation token");
      if (options.env && Object.keys(options.env).some((key) => key.startsWith("PI_"))) throw new Error("Pi/session environment is forbidden on deterministic path");
      return brokerCall(controlFd, match[1], options.signal, options.timeout);
    },
  };
  return createBashToolDefinition(privateWrapperCwd, { operations, exposeSessionEnvironment: false });
}

async function main() {
  const [controlFdArg, operationId, privateWrapperCwd, wrapperTimeoutArg] = process.argv.slice(2);
  if (!controlFdArg || !operationId || !privateWrapperCwd || !wrapperTimeoutArg) throw new Error("private driver arguments missing");
  const controlFd = Number(controlFdArg);
  const wrapperTimeoutSeconds = Number(wrapperTimeoutArg);
  if (!Number.isInteger(controlFd) || controlFd < 3) throw new Error("invalid inherited control fd");
  if (!Number.isFinite(wrapperTimeoutSeconds) || wrapperTimeoutSeconds <= 0) throw new Error("invalid wrapper timeout");
  const tool = createPiDeterministicTool(controlFd, privateWrapperCwd);
  await tool.execute(`arch-gpt-${operationId}`, { command: `arch-gpt-op:${operationId}`, timeout: wrapperTimeoutSeconds }, undefined, undefined, undefined);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => { process.stderr.write(`pi-driver: ${error?.message || "failure"}\n`); process.exitCode = 1; });
}
