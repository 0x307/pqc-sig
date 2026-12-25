// Verifies a pqc-sig ML-DSA-65 JWS with npm `jose`.
//
// stdin : {"jwk": <public AKP JWK>, "jws": "<compact>", "tampered": "<compact, one byte changed>"}
// stdout: {"verified": bool, "payload": "<utf8>", "tampered_accepted": bool, "thumbprint": "<b64url>",
//          "jose_version": "..."}
import * as jose from "jose";
import { readFileSync } from "node:fs";

const input = JSON.parse(readFileSync(0, "utf8"));
const key = await jose.importJWK(input.jwk, "ML-DSA-65");

let verified = false;
let payload = null;
try {
  const result = await jose.compactVerify(input.jws, key, { algorithms: ["ML-DSA-65"] });
  verified = true;
  payload = new TextDecoder().decode(result.payload);
} catch (error) {
  payload = `verify failed: ${error.code ?? error.message}`;
}

let tamperedAccepted = false;
try {
  await jose.compactVerify(input.tampered, key, { algorithms: ["ML-DSA-65"] });
  tamperedAccepted = true;
} catch {
  tamperedAccepted = false;
}

const thumbprint = await jose.calculateJwkThumbprint(input.jwk, "sha256");

console.log(
  JSON.stringify({
    verified,
    payload,
    tampered_accepted: tamperedAccepted,
    thumbprint,
  }),
);
