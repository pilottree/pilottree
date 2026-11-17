// Passkeys: the browser's side of the two ceremonies. The server speaks
// base64url where the browser wants bytes.
import { ApiError, post } from "./api";

function bytes(text: string): ArrayBuffer {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const buffer = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) buffer[i] = binary.charCodeAt(i);
  return buffer.buffer;
}

function text(buffer: ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Whether this browser, at this address, can use passkeys at all. */
export function passkeysSupported(): boolean {
  return window.isSecureContext && typeof window.PublicKeyCredential === "function";
}

/** The device declining, the person cancelling and a timeout all look alike to a page. */
async function ask<T>(ceremony: () => Promise<T | null>): Promise<T> {
  try {
    const credential = await ceremony();
    if (credential) return credential;
  } catch (caught) {
    if (caught instanceof DOMException && caught.name === "InvalidStateError") {
      throw new ApiError(0, "passkey_exists", caught.message);
    }
  }
  throw new ApiError(0, "passkey_cancelled", "the passkey was not used");
}

async function create(options: any): Promise<unknown> {
  const publicKey = {
    ...options.publicKey,
    challenge: bytes(options.publicKey.challenge),
    user: { ...options.publicKey.user, id: bytes(options.publicKey.user.id) },
    excludeCredentials: (options.publicKey.excludeCredentials ?? []).map((item: any) => ({ ...item, id: bytes(item.id) })),
  };
  const credential = await ask(() => navigator.credentials.create({ publicKey }) as Promise<PublicKeyCredential | null>);
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: text(credential.rawId),
    type: credential.type,
    response: { attestationObject: text(response.attestationObject), clientDataJSON: text(response.clientDataJSON) },
    extensions: credential.getClientExtensionResults(),
  };
}

async function answer(options: any): Promise<unknown> {
  const publicKey = {
    ...options.publicKey,
    challenge: bytes(options.publicKey.challenge),
    allowCredentials: (options.publicKey.allowCredentials ?? []).map((item: any) => ({ ...item, id: bytes(item.id) })),
  };
  const credential = await ask(() => navigator.credentials.get({ publicKey }) as Promise<PublicKeyCredential | null>);
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: text(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: text(response.authenticatorData),
      clientDataJSON: text(response.clientDataJSON),
      signature: text(response.signature),
      userHandle: response.userHandle ? text(response.userHandle) : null,
    },
    extensions: credential.getClientExtensionResults(),
  };
}

/** Adds a passkey to the account. For a new account the answer carries the recovery codes. */
export async function addPasskey(name: string): Promise<{ recovery_codes?: string[] }> {
  const { options } = await post<{ options: unknown }>("/api/v1/me/passkeys/begin");
  return post("/api/v1/me/passkeys/finish", { name, credential: await create(options) });
}

/** Presents one of the account's passkeys: `path` is where the answer goes. */
export async function presentPasskey(path: "/api/v1/auth/login/passkey" | "/api/v1/auth/reauth/passkey"): Promise<void> {
  const { options } = await post<{ options: unknown }>("/api/v1/auth/passkey/challenge");
  await post(path, { credential: await answer(options) });
}
