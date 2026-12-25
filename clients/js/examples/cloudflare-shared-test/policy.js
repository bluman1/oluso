// The policy of one site: its own host, and one limit to show that each site counts for itself.
export const policyFor = (host) => ({
  version: `${host}-test`, mode: "enforce", hosts: [host], caught_elsewhere: { verdict: "challenge", ttl: 3600 },
  global_limits: [{ name: "busy", by: "ip", max: 3, window: 600, verdict: "challenge" }],
});
