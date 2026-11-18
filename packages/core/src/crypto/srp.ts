/**
 * SecureAuth — SRP-6a (RFC 5054 / SHA-256) verifier cryptography.
 *
 * The server NEVER receives the master key or password. It stores only a verifier:
 *   v = g^x mod N,  x = SHA256(salt || SHA256(masterKey))
 * Group: RFC 3526 modp14 (2048-bit safe prime, g=2), obtained from Node crypto
 * so no large prime literal can be mistyped.
 */
import * as crypto from 'node:crypto';

const dh = crypto.getDiffieHellman('modp14');
const N = BigInt('0x' + dh.getPrime('hex'));
const g = 2n;
const N_BYTES = 256;

function sha256(...parts: Buffer[]): Buffer {
  return crypto.createHash('sha256').update(Buffer.concat(parts)).digest();
}
function pad(value: bigint): Buffer {
  const hex = value.toString(16).padStart(N_BYTES * 2, '0');
  return Buffer.from(hex, 'hex');
}
function toBig(buffer: Buffer): bigint {
  return BigInt('0x' + (buffer.toString('hex').replace(/^0+/, '') || '0'));
}
function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}
const k = toBig(sha256(pad(N), pad(g)));

export function generateSalt(): string {
  return crypto.randomBytes(16).toString('hex');
}

/** x = SHA256(salt || SHA256(masterKey)); verifier v = g^x mod N. */
export function computeVerifier(masterKey: string, saltHex: string): string {
  const salt = Buffer.from(saltHex, 'hex');
  const x = toBig(sha256(salt, sha256(Buffer.from(masterKey, 'utf8'))));
  return modPow(g, x, N).toString(16).padStart(N_BYTES * 2, '0');
}

export interface ServerEphemeral { B: string; b: string; salt: string }

/** Choose b, compute B = k*v + g^b mod N. Returns the private b for the session store. */
export function serverBegin(verifierHex: string, saltHex: string): ServerEphemeral {
  const v = BigInt('0x' + verifierHex);
  const b = toBig(crypto.randomBytes(32));
  const B = (k * v + modPow(g, b, N)) % N;
  return { B: pad(B).toString('hex'), b: b.toString(16), salt: saltHex };
}

/** Verify client proof M1 and produce server proof M2. */
export function serverComplete(
  bHex: string, verifierHex: string, saltHex: string,
  AHex: string, BHex: string, M1Hex: string, identity: string,
): { ok: boolean; M2?: string; K?: string } {
  const b = BigInt('0x' + bHex);
  const v = BigInt('0x' + verifierHex);
  const A = BigInt('0x' + AHex);
  const B = BigInt('0x' + BHex);
  if (A % N === 0n) return { ok: false };
  const u = toBig(sha256(pad(A), pad(B)));
  const S = modPow((A * modPow(v, u, N)) % N, b, N);
  const K = sha256(pad(S));
  const hN = sha256(pad(N));
  const hg = sha256(pad(g));
  const xor = Buffer.alloc(hN.length);
  for (let i = 0; i < hN.length; i++) xor[i] = hN[i]! ^ hg[i]!;
  const expected = sha256(
    xor,
    sha256(Buffer.from(identity, 'utf8')),
    Buffer.from(saltHex, 'hex'),
    pad(A), pad(B), K,
  );
  if (expected.toString('hex') !== M1Hex.toLowerCase()) return { ok: false };
  const M2 = sha256(pad(A), Buffer.from(M1Hex, 'hex'), K).toString('hex');
  return { ok: true, M2, K: K.toString('hex') };
}

/** Test/client helper — derives A and M1 from a master key. Never used server-side for auth. */
export function clientProof(masterKey: string, saltHex: string, identity: string, BHex: string) {
  const a = toBig(crypto.randomBytes(32));
  const A = modPow(g, a, N);
  const salt = Buffer.from(saltHex, 'hex');
  const x = toBig(sha256(salt, sha256(Buffer.from(masterKey, 'utf8'))));
  const v = modPow(g, x, N);
  const B = BigInt('0x' + BHex);
  const u = toBig(sha256(pad(A), pad(B)));
  // JS BigInt % keeps the sign of the dividend; normalise to [0, N).
  const base = ((B - k * v) % N + N) % N;
  const S = modPow(base, a + u * x, N);
  const K = sha256(pad(S));
  const hN = sha256(pad(N));
  const hg = sha256(pad(g));
  const xor = Buffer.alloc(hN.length);
  for (let i = 0; i < hN.length; i++) xor[i] = hN[i]! ^ hg[i]!;
  const M1 = sha256(
    xor, sha256(Buffer.from(identity, 'utf8')), salt,
    pad(A), pad(B), K,
  ).toString('hex');
  return { A: pad(A).toString('hex'), M1, K: K.toString('hex') };
}
