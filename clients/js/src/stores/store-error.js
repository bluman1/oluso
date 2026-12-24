/** What went wrong in a store. `kind` is "timeout", "network", "status", "redis", "response", or "request". The
 * message holds only this package's own words. What the server said, which can quote a key, is in `cause`. */
export class StoreError extends Error {
  constructor(kind, message, cause) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "StoreError";
    this.kind = kind;
  }
}
