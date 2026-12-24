// IP addresses and networks as Python's ipaddress module reads and writes them (CPython 3.12). Their text goes into
// counter and flag keys, so it has to match to the letter: the shortest run of zeros, a mapped address as
// ::ffff:203.0.113.5, and a zone id kept.
import { isAsciiDigits, isInt, partition, repr, str } from "./py.js";

const BITS = { 4: 32n, 6: 128n };

/** One address. value is a BigInt; zone is what follows % in an IPv6 address, or null. */
export class Address {
  constructor(version, value, zone = null) {
    this.version = version;
    this.value = value;
    this.zone = zone;
  }

  toString() {
    if (this.version === 4) return v4Text(this.value);
    const mapped = this.mapped;
    const text = mapped ? `::ffff:${mapped}` : v6Text(this.value);
    return this.zone ? `${text}%${this.zone}` : text;
  }

  equals(other) { return this.version === other.version && this.value === other.value && this.zone === other.zone; }

  in(network) {
    return this.version === network.version && this.value >> network.host === network.address.value >> network.host;
  }

  /** The IPv4 address inside ::ffff:a.b.c.d, or null. */
  get mapped() {
    return this.version === 6 && this.value >> 32n === 0xffffn ? new Address(4, this.value & 0xffffffffn) : null;
  }

  /** The IPv4 address inside 2002:aabb:ccdd::, or null. */
  get sixToFour() {
    return this.version === 6 && this.value >> 112n === 0x2002n
      ? new Address(4, this.value >> 80n & 0xffffffffn) : null;
  }

  get isPrivate() {
    const address = this.mapped ?? this;
    return PRIVATE[address.version].some((n) => address.in(n)) && !EXCEPT[address.version].some((n) => address.in(n));
  }

  get isGlobal() {
    const address = this.mapped ?? this;
    return !address.in(SHARED) && !address.isPrivate;
  }

  get isLoopback() {
    const address = this.mapped ?? this;
    return address.version === 4 ? address.in(LOOPBACK) : address.value === 1n;
  }

  get isLinkLocal() {
    const address = this.mapped ?? this;
    return address.in(LINK_LOCAL[address.version]);
  }
}

export class Network {
  constructor(address, prefix) {
    this.version = address.version;
    this.prefix = prefix;
    this.host = BITS[address.version] - BigInt(prefix); // bits for the hosts inside it
    const value = address.value >> this.host << this.host;
    this.address = value === address.value ? address : new Address(address.version, value);
  }

  toString() { return `${this.address}/${this.prefix}`; }

  get last() { return new Address(this.version, this.address.value | (1n << this.host) - 1n); }

  get isGlobal() {
    const first = this.address, last = this.last, both = (network) => first.in(network) && last.in(network);
    return !both(SHARED) && !(PRIVATE[this.version].some(both)
      && !EXCEPT[this.version].some((network) => first.in(network) || last.in(network)));
  }
}

function v4Text(value) {
  const number = Number(value);
  return `${number >>> 24}.${number >>> 16 & 255}.${number >>> 8 & 255}.${number & 255}`;
}

function v6Text(value) {
  const parts = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) parts.push((value >> shift & 0xffffn).toString(16));
  let best = -1, size = 1; // the first of the longest runs of zeros, when it's longer than one
  for (let i = 0; i < 8; i++) {
    let end = i;
    while (end < 8 && parts[end] === "0") end++;
    if (end - i > size) [best, size] = [i, end - i];
    if (end > i) i = end;
  }
  return best < 0 ? parts.join(":") : `${parts.slice(0, best).join(":")}::${parts.slice(best + size).join(":")}`;
}

function v4Value(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) return null;
    value = value * 256 + Number(part);
  }
  return BigInt(value);
}

function v6Value(text) {
  if (!text || text.length > 45) return null;
  const parts = text.split(":");
  if (parts.length < 3 || parts.length > 9) return null;
  if (parts.at(-1).includes(".")) {
    const last = v4Value(parts.pop());
    if (last === null) return null;
    parts.push((last >> 16n).toString(16), (last & 0xffffn).toString(16));
    if (parts.length > 9) return null;
  }
  let gap = -1;
  for (let i = 1; i < parts.length - 1; i++) {
    if (parts[i]) continue;
    if (gap >= 0) return null;
    gap = i;
  }
  let high = parts, low = [];
  if (gap >= 0) {
    high = parts.slice(0, gap);
    low = parts.slice(gap + 1);
    if (!high[0]) { if (high.length > 1) return null; high = []; }
    if (!low.at(-1)) { if (low.length > 1) return null; low = []; }
    if (high.length + low.length > 7) return null;
  } else if (parts.length !== 8) return null;
  const all = [...high, ...Array(8 - high.length - low.length).fill("0"), ...low];
  let value = 0n;
  for (const part of all) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
    value = value << 16n | BigInt(parseInt(part, 16));
  }
  return value;
}

/** ipaddress.ip_address, with null where that raises ValueError. */
export function parseAddress(text) {
  if (typeof text !== "string") return null;
  const v4 = v4Value(text);
  if (v4 !== null) return new Address(4, v4);
  if (text.includes("/")) return null;
  const [address, percent, zone] = partition(text, "%");
  if (percent && (!zone || zone.includes("%"))) return null;
  const v6 = v6Value(address);
  return v6 === null ? null : new Address(6, v6, percent ? zone : null);
}

/** ipaddress.ip_network with strict=False. Throws an Error with Python's message. */
export function parseNetwork(given) {
  if (isInt(given) && given >= 0) {
    const value = BigInt(given), version = value < 1n << 32n ? 4 : 6;
    if (value < 1n << 128n) return new Network(new Address(version, value), version === 4 ? 32 : 128);
  }
  const parts = str(given).split("/"), address = parts.length <= 2 ? parseAddress(parts[0]) : null;
  if (address) {
    const prefix = parts.length === 1 ? Number(BITS[address.version]) : prefixOf(parts[1], address.version);
    if (prefix !== null) return new Network(address, prefix);
  }
  throw new Error(`${repr(given)} does not appear to be an IPv4 or IPv6 network`);
}

function prefixOf(text, version) {
  if (isAsciiDigits(text)) {
    const prefix = Number(text);
    if (prefix <= Number(BITS[version])) return prefix;
  }
  if (version === 6) return null;
  const mask = v4Value(text); // a netmask such as 255.255.255.0, or a hostmask such as 0.0.0.255
  if (mask === null) return null;
  for (const value of [mask, mask ^ 0xffffffffn]) {
    const zeros = value.toString(2).padStart(32, "0");
    if (/^1*0*$/.test(zeros)) return zeros.replaceAll("0", "").length;
  }
  return null;
}

const list = (...texts) => texts.map(parseNetwork);
const SHARED = parseNetwork("100.64.0.0/10");
const LOOPBACK = parseNetwork("127.0.0.0/8");
const LINK_LOCAL = { 4: parseNetwork("169.254.0.0/16"), 6: parseNetwork("fe80::/10") };
// CPython 3.12's copy of the IANA registries of addresses that aren't globally reachable.
const PRIVATE = {
  4: list("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4", "255.255.255.255/32"),
  6: list("::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10"),
};
const EXCEPT = {
  4: list("192.0.0.9/32", "192.0.0.10/32"),
  6: list("2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28"),
};
