/**
 * Small crypto helpers. Everything here uses Web Crypto, so the same code runs
 * in Node (tests, CLI) and in the browser (the dashboard).
 */
import { exportJWK, generateKeyPair, type KeyLike } from "jose";
import type { JsonWebKeyLike } from "./types";

export const ALG = "ES256";

export interface KeyPair {
  privateKey: KeyLike;
  publicKey: KeyLike;
  publicJwk: JsonWebKeyLike;
}

/** Make a new ES256 key pair. Each party (IdP, gateway, each agent) has its own. */
export async function newKeyPair(kid: string): Promise<KeyPair> {
  const { privateKey, publicKey } = await generateKeyPair(ALG, { extractable: true });
  const publicJwk = { ...(await exportJWK(publicKey)), kid, alg: ALG, use: "sig" };
  return { privateKey, publicKey, publicJwk };
}

/** SHA-256 as hex. Used to chain audit events together. */
export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

let counter = 0;
/** Short readable ids like "tok_k3x9f2_7". Random part plus a counter so they never repeat. */
export function newId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 8);
  counter += 1;
  return `${prefix}_${rand}_${counter}`;
}

/** Decode a JWT payload without checking it. Only for showing tokens in the UI. */
export function peekJwt(token: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const [h, p] = token.split(".");
  const dec = (s: string) => {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "===".slice((b64.length + 3) % 4);
    const bin = atob(pad);
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
  };
  return { header: dec(h), payload: dec(p) };
}
