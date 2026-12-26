import type { MemoryStore } from "./stores/memory.js";
import type { Store } from "./stores/store.js";

export { flagRank, MemoryStore } from "./stores/memory.js";
export type { Store, StoreOp, StoreResult } from "./stores/store.js";

type WebRequest = globalThis.Request;
type WebResponse = globalThis.Response;

export type Verdict = "allow" | "challenge" | "hold" | "block";
export type HeaderPair = [name: string, value: string];
export type HeadersGiven = Iterable<readonly [string, unknown]> | Record<string, unknown>;
export type Keys = Record<string, string | number | bigint | null | undefined>;
export type Secret = string | Uint8Array;

// The request

export interface RequestOptions {
  query?: string;
  ip?: string;
  country?: string;
  asn?: number | null;
  /** The body as text. */
  body?: string;
  /** Unix time in seconds. */
  ts?: number;
  headers_complete?: boolean;
  /** https, http, or "" when the source doesn't say. */
  scheme?: string;
  /** False when the request had a body that isn't passed on whole. */
  body_complete?: boolean;
  /** True when the request target as sent held a #. */
  fragment?: boolean;
}

/** One HTTP request as Oluso judges it. Not the platform's Request: Runtime.read turns one into the other. */
export class Request {
  constructor(fields: RequestOptions & { method: string; host: string; path: string; headers?: Record<string, string> });
  /** build also takes the body as bytes, and reads them as UTF-8 the way the adapters do. */
  static build(method: string, host: string, path: string, headers?: HeadersGiven,
    options?: Omit<RequestOptions, "body"> & { body?: string | ArrayBuffer | ArrayBufferView }): Request;
  method: string;
  host: string;
  path: string;
  /** Lowercase names. */
  headers: Record<string, string>;
  query: string;
  ip: string;
  country: string;
  asn: number | null;
  body: string;
  ts: number;
  headers_complete: boolean;
  scheme: string;
  body_complete: boolean;
  fragment: boolean;
  readonly canonical_path: string;
  readonly segment_path: string;
  readonly user_agent: string;
  readonly method_override: string;
  /** "" when the request doesn't send it. */
  header(name: string): string;
  hasHeader(name: string): boolean;
  cookies(name?: string | null): HeaderPair[];
  cookie(name: string): string;
}

/** [path, query, fragment] of a request target as the client sent it. */
export function splitTarget(target: string): [path: string, query: string, fragment: boolean];
/** What counts as one sender: an IPv4 address, or an IPv6 address's /64. */
export function networkKey(ip: string): string;
export function networkBlock(ip: string, ipv4?: number, ipv6?: number): string;
export function clientId(req: Request): string;
export function fingerprint(req: Request): string;
/** The records a request names, for object limits to count. */
export function objectIds(req: Request): string[];
export function objectId(req: Request): string | null;

// The policy and the rule pack

export class PolicyError extends Error {}
export class RulepackError extends Error {}

/** A checked policy. See docs/policy.md for the fields of the JSON. */
export class Policy {
  private constructor();
  readonly version: string;
  readonly mode: "shadow" | "enforce";
  /** Every outcome an app can report under this policy. */
  readonly outcome_names: string[];
  /** Things that load but are often mistakes. rule_keys names the keys the rule pack's custom rules read. */
  warnings(rule_keys?: Iterable<string>): string[];
}

/** A checked rule pack. */
export class Rulepack {
  private constructor();
  readonly name: string;
  readonly version: string;
  readonly digest: string;
  readonly label: string;
  /** Things that load but need attention. now is a Unix time in seconds. */
  warnings(now?: number): string[];
}

/** From an object, or JSON text. Throws PolicyError. */
export function loadPolicy(source: object | string): Policy;
/** From an object, JSON text, or the name of a pack that ships with Oluso, such as "oluso:default", which is also what
 * you get with no source. Throws RulepackError. */
export function loadRulepack(source?: object | string | null): Rulepack;

// The decision

/** What the app knows about who is signed in. A plain object with these fields works too. */
export interface AccountFields {
  email?: string;
  email_verified?: boolean;
  phone_verified?: boolean;
  identity_verified?: boolean;
  payment_verified?: boolean;
  age_days?: number;
  approved?: boolean;
}

export class Account implements Required<AccountFields> {
  constructor(fields?: AccountFields);
  email: string;
  email_verified: boolean;
  phone_verified: boolean;
  identity_verified: boolean;
  payment_verified: boolean;
  age_days: number;
  approved: boolean;
}

/** From 0 (nothing proven) to 5 (verified and established). */
export function trustTier(account: AccountFields | null | undefined, rulepack: Rulepack): number;

export class Signal {
  constructor(key: string, weight: number, reason: string, hard?: boolean);
  key: string;
  weight: number;
  reason: string;
  hard: boolean;
}

/** One request's verdict, and why. */
export class Decision {
  constructor(fields?: Partial<Omit<Decision, "blocked" | "event">>);
  reference: string;
  verdict: Verdict;
  /** False in shadow mode, where a verdict stops nothing. */
  enforced: boolean;
  score: number;
  signals: Signal[];
  limits: string[];
  trust: number | null;
  route: string;
  action: string;
  kind: string;
  policy: string;
  rulepack: string;
  rulepack_digest: string;
  fingerprint: string;
  target_hash: string;
  ts: number;
  notes: string[];
  /** A challenge that solving the puzzle would lift. */
  passable: boolean;
  key_hashes: Record<string, string>;
  shadow_rules: string[];
  /** True when the caller should stop the request now. */
  readonly blocked: boolean;
  /** The decision as a log line's fields. */
  event(req: Request): Record<string, unknown>;
}

export interface DecideOptions {
  /** The policy action, for a request the URL alone doesn't identify. */
  action?: string | null;
  /** The account a sign-in or reset is for. Only its salted hash is kept. */
  target?: string | null;
  account?: AccountFields | null;
  keys?: Keys | null;
}

export interface OutcomeOptions {
  /** failure, success, not_found, or an outcome the policy declares. */
  outcome?: string | null;
  /** Keys the app learned while answering. */
  keys?: Keys | null;
}

export interface EngineOptions {
  /** Memory when unset. */
  store?: Store | null;
  /** Called with an event for each verdict other than allow. */
  sink?: ((event: Record<string, unknown>) => void) | null;
  /** Unix time in seconds. */
  clock?: () => number;
  target_salt?: Secret;
  /** 16 bytes or more. Without one, nobody can pass a challenge. */
  challenge_secret?: Secret | null;
  /** By provider name, as in { turnstile: "0x..." } */
  provider_secrets?: Record<string, string>;
  providers?: Iterable<Provider | (new () => Provider)>;
  /** n random bytes. Default: crypto.getRandomValues. */
  random?: (n: number) => Uint8Array;
  /** Reaches a challenge provider. Default: the global fetch. */
  fetch?: typeof fetch;
}

export interface Puzzle {
  token: string;
  algorithm: string;
  /** Leading zero bits. Absent when a provider takes the puzzle's place. */
  difficulty?: number;
  expires_in: number;
  /** What a provider's widget needs. */
  provider?: { name: string; site_key: string; script: string; [option: string]: unknown };
}

export class Engine {
  constructor(policy: Policy, rulepack: Rulepack, options?: EngineOptions);
  readonly policy: Policy;
  readonly rulepack: Rulepack;
  readonly store: Store;
  sink: ((event: Record<string, unknown>) => void) | null;
  /** Replace the rule pack or policy. Requests already in decide finish on the versions they started with. */
  swap(next: { rulepack?: Rulepack | null; policy?: Policy | null }): void;
  /** True when the decision depends on who is signed in. */
  needsAccount(req: Request): boolean;
  /** Rejects when the store does. Runtime.check lets the request through instead. */
  decide(req: Request, options?: DecideOptions): Promise<Decision>;
  recordOutcome(req: Request, decision: Decision, status: number, options?: OutcomeOptions): Promise<void>;
  /** Null when the engine has no challenge secret. */
  issueChallenge(req: Request): Promise<Puzzle | null>;
  /** The pass cookie's value for a right answer, or null. */
  submitChallenge(req: Request, token: string,
    options?: { answer?: string | null; provider_token?: string | null }): Promise<string | null>;
}

// Challenges

export const PASS_COOKIE: "oluso_pass";
/** The first answer that meets the difficulty. */
export function solve(token: string, difficulty: number): string;
/** The Set-Cookie value for a pass. config is the policy's challenge. */
export function passCookie(value: string, config: object, secure: boolean): string;
/** The HTML challenge page. */
export function page(puzzle: Puzzle, reference: string, submit: string, reload: boolean, nonce: string,
  provider?: Provider | null): string;
/** The Content-Security-Policy for that page. */
export function pagePolicy(nonce: string, provider?: Provider | null): string;

export interface ProviderConfig {
  name: string;
  site_key: string;
  [option: string]: unknown;
}

/** What a token has to match. */
export class Expected {
  constructor(fields: { secret: string; site_key: string; hosts: string[]; fetch?: typeof fetch; binding?: string;
    min_score?: number; send_ip?: boolean; timeout?: number });
  readonly secret: string;
  readonly fetch: typeof fetch;
  site_key: string;
  hosts: string[];
  /** 32 hex characters that stand for this one challenge. */
  binding: string;
  min_score: number;
  send_ip: boolean;
  /** Seconds. */
  timeout: number;
}

/** reason goes in the log, so never put a secret or a token in it. */
export class Result {
  constructor(ok: boolean, reason?: string);
  ok: boolean;
  reason: string;
}

/** One challenge service. To add yours, extend this, set the fields, and write verify. */
export class Provider {
  name: string;
  /** The address of the widget's script. {site_key} stands for the site key. */
  script: string;
  calls_ready: boolean;
  csp: Record<string, string[]>;
  /** JavaScript as text: function (box, options, pass, fail). */
  widget: string;
  siteverify: string;
  max_token: number;
  test_secrets: Set<string>;
  options(config: ProviderConfig, binding: string): Record<string, unknown>;
  describe(config: ProviderConfig, binding: string): Record<string, unknown>;
  /** Only new Result(true) earns a pass. */
  verify(token: string, request: Request, expected: Expected): Promise<Result>;
  /** Ask a siteverify endpoint: [its answer, ""] when it says success, or [null, reason]. */
  ask(token: string, request: Request, expected: Expected, fields?: Record<string, string>):
    Promise<[data: Record<string, unknown>, reason: ""] | [data: null, reason: string]>;
  testing(expected: Expected): boolean;
  hostAllowed(data: Record<string, unknown>, expected: Expected): boolean;
}

export class Turnstile extends Provider {}
export class HCaptcha extends Provider {}
export class RecaptchaV2 extends Provider {}
export class RecaptchaV3 extends Provider {}

/** Issues challenges, checks answers, and redeems passes. The engine makes its own. */
export class Challenges {
  constructor(secret: Secret, store: Store, options?: Pick<EngineOptions,
    "clock" | "provider_secrets" | "providers" | "random" | "fetch">);
  readonly providers: Map<string, Provider>;
}

// The runtime

export interface Settings {
  /** The policy: an object, its JSON as text, or a loaded one. */
  POLICY: object | string | Policy;
  /** A rule pack, the same way, or the name of one that ships with Oluso. Default: oluso:default */
  RULEPACK?: object | string | Rulepack | null;
  /** Default: memory, which every isolate and process counts in on its own. */
  STORE?: Store | "memory" | null;
  /** Networks of the proxies in front of the app, as in ["10.0.0.0/8"]. */
  TRUSTED_PROXIES?: string[];
  TRUST_SOCKET_PEER?: boolean;
  /** Default: X-Forwarded-For */
  CLIENT_IP_HEADER?: string | null;
  COUNTRY_HEADER?: string | null;
  ASN_HEADER?: string | null;
  /** Default: username, email, phone, phone_number */
  TARGET_FIELDS?: string[];
  /** Called with the standard Request when a decision needs the account. */
  TRUST_PROVIDER?: ((request: WebRequest) => AccountFields | null | Promise<AccountFields | null>) | null;
  /** Body fields for each of the policy's keys. */
  KEY_FIELDS?: Record<string, string[]>;
  /** A request header for each of the policy's keys. */
  KEY_HEADERS?: Record<string, string>;
  KEY_PROVIDER?: ((request: WebRequest) => Keys | null | Promise<Keys | null>) | null;
  /** Bytes of body Oluso reads. Default: 1048576 */
  MAX_BODY?: number;
  TARGET_SALT?: Secret | null;
  /** 16 bytes or more. Default: OLUSO_CHALLENGE_SECRET, where there is a process.env. */
  CHALLENGE_SECRET?: Secret | null;
  /** Default: /.oluso/challenge */
  CHALLENGE_PATH?: string;
  PROVIDER_SECRETS?: Record<string, string>;
  CHALLENGE_PROVIDERS?: (Provider | (new () => Provider))[];
  /** Default: X-Oluso-Outcome */
  OUTCOME_HEADER?: string | null;
  /** Seconds. Default: 120 */
  RETRY_AFTER?: number;
  /** Log every verdict other than allow. Default: true */
  LOG_EVENTS?: boolean;
  /** Let requests through when Oluso itself fails. Default: true */
  FAIL_OPEN?: boolean;
  /** Hooks that get an alert per attack, as an object or JSON text. See docs/alerts-and-blocklists.md. */
  ALERTS?: AlertSettings | string | null;
  /** The Python adapters' settings, which do nothing here. */
  REDIS_URL?: string | null;
  REDIS_TIMEOUT?: number;
  CHECK_EVERY?: number;
}

export interface RuntimeOptions extends Pick<EngineOptions, "clock" | "random" | "fetch"> {
  /** Takes the place of the STORE setting. */
  store?: Store | null;
  /** Reads the ${NAME} values in ALERTS. Default: the environment. */
  lookup?: (name: string) => string | undefined;
}

/** What the platform knows about the connection. */
export interface Connection {
  /** The address that connected to the app, or the client's own when the platform names it. */
  ip?: string | null;
  country?: string | null;
  asn?: number | string | null;
  scheme?: string | null;
  /** The request target as the client sent it. Default: the Request's url, whose dot segments are resolved already. */
  url?: string;
}

export interface CheckOptions extends Connection, DecideOptions {
  /** Goes in front of the challenge path when the app is mounted under one. */
  prefix?: string;
}

export interface Checked {
  /** Null when the request couldn't be read. */
  req: Request | null;
  /** Null on the challenge path, and when Oluso failed and FAIL_OPEN let the request through. */
  decision: Decision | null;
  /** The Response to send now, or null when the request goes on to the app. */
  response: WebResponse | null;
}

/** A response Oluso sends itself. */
export class Answer {
  constructor(status: number, headers?: HeaderPair[], body?: string);
  status: number;
  headers: HeaderPair[];
  body: string;
  toResponse(): WebResponse;
}

/** The engine and everything around it that an adapter needs. One per app or isolate. */
export class Runtime {
  constructor(settings: Settings, options?: RuntimeOptions);
  readonly engine: Engine;
  readonly conf: Required<Settings>;
  /** Sends the ALERTS setting's alerts, or null without it. */
  readonly alerter: Alerter | null;
  /** TRUSTED_PROXIES, parsed. */
  readonly proxies: readonly object[];
  /** The challenge path, in canonical form. */
  readonly challenge_path: string;
  /** Bytes an answer to a challenge may take. */
  readonly submit_limit: number;

  check(request: WebRequest, options?: CheckOptions): Promise<Checked>;
  /** The decision alone, or null when Oluso failed and FAIL_OPEN lets the request through. */
  check(request: Request, options?: DecideOptions): Promise<Decision | null>;
  /** Count the app's answer. Never throws. Wrap it in waitUntil where the platform ends work with the response. */
  record(req: Request, decision: Decision | null, status: number, options?: OutcomeOptions): Promise<void>;

  isChallengePath(request: WebRequest | Request): boolean;
  challengeEndpoint(request: WebRequest, options?: Connection & { prefix?: string }): Promise<WebResponse>;
  challengeEndpoint(request: Request, options?: { prefix?: string }): Promise<Answer>;

  /** The Oluso request for a standard one. */
  read(request: WebRequest, options?: Connection): Promise<Request>;
  /** The Oluso request, from its parts as the server got them. */
  request(method: string, host: string, path: string, query: string, headers: HeadersGiven, remote: string,
    options?: { body?: string; body_complete?: boolean; scheme?: string; named_client?: boolean;
      edge_headers?: boolean; fragment?: boolean }): Request;
  target(req: Request): string | null;
  keys(req: Request, request?: WebRequest | null): Promise<Keys>;
  needsAccount(req: Request): boolean;
  /** What to send when a request stops at Oluso. */
  answer(decision: Decision, req: Request, options?: { prefix?: string; status?: number | null }): Promise<Answer>;
  puzzle(req: Request, reference: string, options?: { prefix?: string; status?: number }): Promise<Answer>;

  /** The outcome the app named in its response headers, and the response without that header. */
  takeOutcome(response: WebResponse): [outcome: string | null, response: WebResponse];
  takeOutcome(headers: HeaderPair[]): [outcome: string | null, headers: HeaderPair[]];
}

/** The settings over their defaults. Throws on an unknown name. */
export function settingsFrom(values: Settings): Required<Settings>;
/** The client's address, given the peer's, the header's value, and the proxies' networks as Runtime parsed them. */
export function pickClientIp(remote: string, headerValue: string, proxies: Runtime["proxies"],
  socketTrusted?: boolean): string;

/** The store failed. */
export class StoreUnavailable extends Error {}

export interface Logger {
  warning(message: string): void;
  error(message: string, error?: unknown): void;
}

/** Send the engine's log lines somewhere other than the console. Returns the logger it replaces. */
export function setLogger(logger: Logger): Logger;

/** One place alerts go. ${NAME} in url, headers, secret, and routing_key is read from the environment. */
export interface AlertHook {
  name: string;
  type?: "webhook" | "jsonl";
  url?: string;
  /** A jsonl hook's file, or stdout or stderr. A file needs Node.js, Bun, or Deno. */
  path?: string;
  format?: "event" | "ocsf" | "slack" | "pagerduty";
  routing_key?: string;
  verdicts?: Array<"block" | "hold" | "challenge">;
  shadow?: boolean;
  hosts?: string[];
  routes?: string[];
  headers?: Record<string, string>;
  secret?: string;
  timeout_ms?: number;
  max_retries?: number;
  cooldown_sec?: number;
  /** The most alerts this hook sends in a minute. Default 30. */
  max_per_minute?: number;
}

export interface AlertSettings {
  hooks: AlertHook[];
}

export class Alerter {
  /** site maps a request's host to the policy's site, so alerts group the way counters do. */
  constructor(hooks: unknown[], options?: { queue?: number; clock?: () => number; fetch?: typeof fetch;
    sleep?: (seconds: number) => Promise<void>; site?: ((host: string) => string) | null });
  readonly dropped: number;
  readonly sent: Record<string, number>;
  readonly failed: Record<string, number>;
  pending(): Promise<void> | null;
  flush(): Promise<void>;
  /** Sends each hook's alert for the attacks it held back, if the minute has room. How many went. */
  digests(now?: number): number;
  test(name?: string | null): Promise<Record<string, boolean>>;
}

export function loadAlerts(value: AlertSettings | string | null | undefined,
  lookup?: (name: string) => string | undefined): unknown[];

