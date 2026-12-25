// Makes an ML-DSA-65 JWS with npm `jose` for pqc-sig to verify.
//
// stdout: {"public_jwk": {...}, "private_jwk": {...}, "jws": "<compact>", "thumbprint": "<b64url>"}
import * as jose from "jose";

const { publicKey, privateKey } = await jose.generateKeyPair("ML-DSA-65", { extractable: true });
const publicJwk = await jose.exportJWK(publicKey);
const privateJwk = await jose.exportJWK(privateKey);

const jws = await new jose.CompactSign(new TextEncoder().encode("signed by npm jose"))
  .setProtectedHeader({ alg: "ML-DSA-65" })
  .sign(privateKey);

const thumbprint = await jose.calculateJwkThumbprint(publicJwk, "sha256");

console.log(JSON.stringify({ public_jwk: publicJwk, private_jwk: privateJwk, jws, thumbprint }));
