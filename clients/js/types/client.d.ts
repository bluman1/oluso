import type { Runtime } from "./engine.js";

export type HeaderPair = [name: string, value: string];
export type Keys = Record<string, string | number | null | undefined>;

export interface Answer {
  status: number;
  headers: HeaderPair[];
  body: string;
}

export interface Decision {
  /** Null when the request went through because the sidecar, or the engine, couldn't answer. */
  reference: string | null;
  verdict: "allow" | "challenge" | "hold" | "block" | null;
  /** False in shadow mode, where a verdict stops nothing. */
  enforced: boolean;
  /** True when `answer` must be sent instead of running the app. */
  stop: boolean;
  record: boolean;
  answer: Answer | null;
}

export type ErrorKind = "timeout" | "network" | "status" | "response" | "hook" | "request" | "engine";

export class OlusoError extends Error {
  readonly kind: ErrorKind;
}

export interface HookDetails {
  /** The bytes of body read so far, or null when there's no body or it's over maxBody. */
  body: Uint8Array | null;
}

/** Called with the framework's request before the check. */
export type Hook<Req, Value> =
  (request: Req, details: HookDetails) => Value | null | undefined | Promise<Value | null | undefined>;

/** What the app knows about the signed-in account. The sidecar refuses a field that isn't listed here. */
export interface Account {
  email?: string;
  email_verified?: boolean;
  phone_verified?: boolean;
  identity_verified?: boolean;
  payment_verified?: boolean;
  approved?: boolean;
  age_days?: number;
}

/** What the app's own edge says about the connection. */
export interface Edge {
  country?: string | null;
  asn?: number | null;
  scheme?: "http" | "https" | null;
}

export interface OlusoOptions<Req = any> {
  /** The engine, run in this process in place of a sidecar. url, token, and timeout then do nothing. failOpen and
   * outcomeHeader come from its FAIL_OPEN and OUTCOME_HEADER, and giving one that says otherwise throws. Its
   * KEY_PROVIDER and TRUST_PROVIDER get the request the adapter got. */
  runtime?: Runtime;
  /** The sidecar's address. Default: http://127.0.0.1:9180 */
  url?: string;
  /** Default: the OLUSO_API_TOKEN environment variable. */
  token?: string;
  /** Milliseconds to wait for a check. Default: 300. An answer to a challenge gets at least 15 seconds. */
  timeout?: number;
  /** Let a request through when the check fails. Default: true, or the runtime's FAIL_OPEN. When false, it gets a
   * 503. */
  failOpen?: boolean;
  /** Bytes of body sent to the sidecar. A bigger body goes as an empty one. Default: 1048576, or the runtime's
   * MAX_BODY. */
  maxBody?: number;
  /** Default: X-Oluso-Outcome, or the runtime's OUTCOME_HEADER. Empty means none. */
  outcomeHeader?: string;
  action?: Hook<Req, string>;
  target?: Hook<Req, string>;
  keys?: Hook<Req, Keys>;
  account?: Hook<Req, Account>;
  /** The client's country, network, and scheme, from a source the client can't write to. */
  edge?: Hook<Req, Edge>;
  /** Called with each failure in place of the default log line. */
  onError?: (error: OlusoError) => void;
}

/** What the app reads and sets for one request. */
export interface RequestState {
  readonly decision: Decision;
  readonly reference: string | null;
  readonly verdict: Decision["verdict"];
  readonly outcome: string | null;
  readonly keys: Keys | null;
  /** success, failure, not_found, or an outcome the policy declares. Wins over the outcome header. */
  setOutcome(outcome: string): void;
  /** Keys the app learned while answering, such as a declined card's fingerprint. */
  addKeys(keys: Keys): void;
}

export interface CheckRequest extends Edge {
  method: string;
  /** Path and query as received. */
  url: string;
  host: string;
  clientIp: string;
  headers: HeaderPair[];
  body?: string | Uint8Array | null;
  /** True when there's a body that isn't given here whole. */
  bodyCut?: boolean;
  action?: string | null;
  target?: string | null;
  keys?: Keys | null;
  account?: Account | null;
}

export interface RecordDetails {
  status: number;
  outcome?: string | null;
  keys?: Keys | null;
}

/** The client itself, for a framework with no adapter or a check inside a handler. */
export class Oluso<Req = any> {
  constructor(options?: OlusoOptions<Req>);
  /** Never throws. With runtime, native is the request the app got, which KEY_PROVIDER and TRUST_PROVIDER are called
   * with; without it they aren't asked. */
  check(request: CheckRequest, native?: unknown): Promise<Decision>;
  /** Never throws. False means the sidecar didn't take it. With runtime, pass the decision check returned. */
  record(reference: string | Decision | null, details: RecordDetails): Promise<boolean>;
  /** Records what a RequestState holds, once the app has answered. */
  finish(state: RequestState, status: number, headerOutcome?: string | null): Promise<boolean>;
  /** The alerts the runtime is sending, or null when there are none. Hand it to the platform's waitUntil. */
  alertsSent(): Promise<void> | null;
}
