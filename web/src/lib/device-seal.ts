import { binding, type DeviceInput } from "./ssh-device";

const encode = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b)));

// Only the encrypted envelope crosses the HTTP boundary or goes into the database.
export async function sealCredential(publicKey: string, device: DeviceInput, secret: string) {
  return sealBoundCredential(publicKey,binding(device),secret);
}

export async function sealBoundCredential(publicKey:string, context:string, secret:string) {
  const bytes = new TextEncoder();
  const rsa = await crypto.subtle.importKey("spki", Uint8Array.from(atob(publicKey), c => c.charCodeAt(0)),
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["wrapKey"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: bytes.encode(context) }, key, bytes.encode(secret));
  const wrapped = await crypto.subtle.wrapKey("raw", key, rsa, "RSA-OAEP");
  return [encode(wrapped), encode(iv.buffer), encode(cipher)].join(".");
}
