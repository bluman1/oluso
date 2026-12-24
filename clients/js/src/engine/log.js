// Where the engine's own warnings go: the console, which every runtime has. An app can send them elsewhere.

let sink = {
  warning: (message) => console.warn(message),
  error: (message, error) => (error === undefined ? console.error(message) : console.error(message, error)),
};

/** Replace the console: an object with warning(message) and error(message, error). Returns the one it replaces. */
export function setLogger(logger) {
  const before = sink;
  sink = logger;
  return before;
}

export const log = {
  warning: (message) => sink.warning(message),
  error: (message, error) => sink.error(message, error),
};
