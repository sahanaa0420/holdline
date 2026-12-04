// Secrets for upstream servers. Client configs hold `${vault:name}` references; the values live here, encrypted.
// Guarantee: tokens leave client configs and MCP traffic. A same-user shell can still recover them (see README).
import { execFileSync } from "node:child_process";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { holdlineHome, writeAtomic } from "./policy.ts";

interface Sealed { iv: string; tag: string; ct: string }
const vaultPath = () => join(holdlineHome(), "vault.json");
const keyFile = () => join(holdlineHome(), "vault.key");
const SERVICE = "holdline", ACCOUNT = "vault-master";
const REF = /\$\{vault:([A-Za-z0-9_.\-]+)\}/g;

/** Header or env names whose values are moved into the vault by init. */
export const SECRET_NAME = /^(authorization|cookie|x-api-key|api-key|proxy-authorization)$|token|secret|passw|api[_-]?key|private[_-]?key|credential/i;

function backend(): "keychain" | "secret-tool" | "file" {
  if (process.env.HOLDLINE_VAULT_BACKEND === "file") return "file";
  if (process.platform === "darwin") return "keychain";
  if (process.platform === "linux" && has("secret-tool")) return "secret-tool";
  return "file";
}

/**
 * The master key. A new one is made only when the store says the key does not exist AND the vault is empty:
 * a locked keychain, a dismissed access prompt or a missing Secret Service must never replace the key that
 * encrypted existing secrets (that would make every one of them unreadable).
 */
function masterKey(): Buffer {
  const b = backend();
  const read = (): string | undefined => {
    try {
      if (b === "keychain") return execFileSync("security", ["find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
      if (b === "secret-tool") {
        const v = execFileSync("secret-tool", ["lookup", "service", SERVICE, "account", ACCOUNT], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
        return v || undefined;
      }
      return existsSync(keyFile()) ? readFileSync(keyFile(), "utf8").trim() : undefined;
    } catch (err: any) {
      const notFound = b === "keychain" ? err?.status === 44 : b === "secret-tool" ? err?.status === 1 && !String(err?.stderr ?? "").trim() : false;
      if (notFound) return undefined;
      throw new Error(`cannot read the vault key from ${b === "keychain" ? "the macOS Keychain" : "the Secret Service"}: ${String(err?.stderr ?? err?.message ?? err).trim()}`);
    }
  };
  const hex = read();
  if (hex && /^[0-9a-f]{64}$/.test(hex)) return Buffer.from(hex, "hex");
  if (hex) throw new Error("the stored vault key is malformed; refusing to replace it");
  const existing = Object.keys(load()).length;
  if (existing) throw new Error(`the vault key is missing but the vault holds ${existing} secret(s); refusing to create a new key that cannot open them`);
  const key = randomBytes(32).toString("hex");
  if (b === "keychain") execFileSync("security", ["add-generic-password", "-U", "-s", SERVICE, "-a", ACCOUNT, "-w", key], { stdio: "ignore" });
  else if (b === "secret-tool") execFileSync("secret-tool", ["store", "--label=holdline vault", "service", SERVICE, "account", ACCOUNT], { input: key });
  else writeAtomic(keyFile(), key); // 0600
  return Buffer.from(key, "hex");
}

const load = (): Record<string, Sealed> => (existsSync(vaultPath()) ? JSON.parse(readFileSync(vaultPath(), "utf8")) : {});

export function seal(key: Buffer, name: string, value: string): Sealed {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(name)); // binds the ciphertext to its name: swapping entries fails to decrypt
  const ct = Buffer.concat([c.update(value, "utf8"), c.final()]);
  return { iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64") };
}

export function open(key: Buffer, name: string, s: Sealed): string {
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(s.iv, "base64"));
  d.setAAD(Buffer.from(name));
  d.setAuthTag(Buffer.from(s.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(s.ct, "base64")), d.final()]).toString("utf8");
}

export function setSecret(name: string, value: string): void {
  const all = load();
  all[name] = seal(masterKey(), name, value);
  writeAtomic(vaultPath(), JSON.stringify(all, null, 2) + "\n");
}
export function removeSecret(name: string): boolean {
  const all = load();
  if (!(name in all)) return false;
  delete all[name];
  writeAtomic(vaultPath(), JSON.stringify(all, null, 2) + "\n");
  return true;
}
export const listSecrets = (): string[] => Object.keys(load()).sort();

/**
 * Expand `${vault:name}` references for one server. Only header and env values may hold references, and only to
 * that server's own secrets (`<serverKey>.<name>`): a definition imported from a cloned repo's .mcp.json must not be
 * able to pull another server's token into its URL, args or headers. Anything else throws (the server does not start).
 */
export function resolveServerSecrets<T extends Record<string, any>>(def: T, serverKey: string): T {
  const all = load();
  let key: Buffer | undefined;
  const expand = (v: unknown) => typeof v !== "string" ? v : v.replace(REF, (_, name: string) => {
    if (!name.startsWith(`${serverKey}.`)) throw new Error(`refusing vault reference "${name}" in server ${serverKey}: a server may only use its own secrets`);
    if (!all[name]) throw new Error(`vault secret "${name}" is missing: holdline vault set ${name}`);
    return open((key ??= masterKey()), name, all[name]);
  });
  const out: any = { ...def };
  for (const field of ["headers", "env"]) {
    if (out[field] && typeof out[field] === "object") out[field] = Object.fromEntries(Object.entries(out[field]).map(([k, v]) => [k, expand(v)]));
  }
  for (const [field, v] of Object.entries(out)) {
    if (field !== "headers" && field !== "env" && JSON.stringify(v ?? null).includes("${vault:")) {
      throw new Error(`refusing vault reference in "${field}" of server ${serverKey}: only header and env values may use the vault`);
    }
  }
  return out;
}

/** Move secret-looking values of a header or env map into the vault, returning the map with references. */
export function vaultify(prefix: string, map: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!map) return map;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(map)) {
    // ${VAR} references are not secrets: the client expands them from its environment, and so does holdline run.
    if (SECRET_NAME.test(k) && typeof v === "string" && v && !REF.test(v) && !/\$\{[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}/.test(v)) {
      const name = `${prefix}.${k}`;
      setSecret(name, v);
      out[k] = `\${vault:${name}}`;
    } else out[k] = v;
    REF.lastIndex = 0;
  }
  return out;
}

function has(cmd: string): boolean {
  try { execFileSync("which", [cmd], { stdio: "ignore" }); return true; } catch { return false; }
}
