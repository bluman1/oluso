/** What a challenge provider's widget needs, as Oluso sends it. */
export interface ProviderChallenge {
  token: string;
  expires_in: number;
  submit: string;
  provider: {
    /** turnstile, hcaptcha, recaptcha_v2, recaptcha_v3, or the site's own provider. */
    name: string;
    site_key: string;
    /** The address of the provider's script, from a list in this client. It's never the one in the response, and it's
     * missing for a provider that doesn't ship with Oluso: use an address from your own code. */
    script?: string;
    /** Pass these to the widget when they're present. Oluso checks that they come back. */
    action?: string;
    cdata?: string;
    size?: string;
    [option: string]: unknown;
  };
}

export interface ChallengeOptions {
  /** The fetch to wrap. Default: the page's own. */
  fetch?: typeof globalThis.fetch;
  /** A puzzle harder than this many bits goes back to the caller unsolved. Default: 24 */
  maxDifficulty?: number;
  /** Origins besides the page's own whose challenges to answer, such as https://api.example.com. A 429 from any other
   * origin goes back to the caller. Default: none */
  origins?: string[];
  /** Shows a challenge provider's widget and returns its token. The signal aborts when nobody waits for the answer any
   * more. Without this, a provider's challenge goes back to the caller as a 429. */
  widget?: (challenge: ProviderChallenge, options: { signal: AbortSignal }) => Promise<string> | string;
}

/** Returns a fetch that answers Oluso's challenges and repeats the request once. */
export function createFetch(options?: ChallengeOptions): typeof globalThis.fetch;

/** Replaces the page's fetch. Returns a function that puts the old one back. */
export function install(options?: ChallengeOptions): () => void;

/** The first whole number, as text, whose hash with the token starts with `difficulty` zero bits. */
export function solve(token: string, difficulty: number, options?: { signal?: AbortSignal }): Promise<string>;
export function leadingZeroBits(bytes: Uint8Array): number;
export function sha256(bytes: Uint8Array): Uint8Array;
