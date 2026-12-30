import { createSignalProtocolClient } from "@open-e2ee/signal-protocol-sdk";
import {
  createCompositeIdentityV1,
  generateEcOneTimePreKeys,
  generateEcSignedPreKey,
  generateEcSignedPreKeyId,
  generateKemOneTimePreKeys,
  generateKyberLastResortPreKey,
} from "@open-e2ee/signal-protocol-sdk/keys";
import { indexedDbStore } from "@open-e2ee/signal-protocol-sdk/local/store/web";

const RELAY_URL =
  import.meta.env.VITE_CHAT_RELAY_URL ?? "http://127.0.0.1:8010";

const ONE_TIME_KEY_TARGET = 25;
const PREKEY_REFILL_THRESHOLD = 10;
const ACCOUNT_BINDING_KEY = "tcp-sentinel-chat-account-id";

let activeSignalClient = null;
let activeStorage = null;
let activeUserId = null;
let activeAccessToken = null;

async function relayRequest(path, { method = "GET", token, body } = {}) {
  const headers = {};

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${RELAY_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const payload = await response.json().catch(() => null);

  if (!response.ok) {
    const detail = payload?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : detail
          ? JSON.stringify(detail)
          : `Relay request failed with HTTP ${response.status}`;

    throw new Error(message);
  }

  return payload;
}

function nextKeyId(keys, highestServerKeyId = 0) {
  const localNext =
    keys.length === 0
      ? 1
      : Math.max(...keys.map((key) => key.keyId)) + 1;

  return Math.max(localNext, highestServerKeyId + 1);
}

async function ensureLocalPublicKeys(
  storage,
  identityKeyPair,
  serverStatus,
) {
  let signedPreKey = await storage.getEcSignedPreKey(undefined, "aci");

  if (!signedPreKey) {
    const keyId = await generateEcSignedPreKeyId();
    signedPreKey = await generateEcSignedPreKey(identityKeyPair, keyId);
    await storage.storeEcSignedPreKey(signedPreKey, "aci");
  }

  let lastResortKem = await storage.getKyberPreKey("aci");

  if (!lastResortKem) {
    lastResortKem = await generateKyberLastResortPreKey(identityKeyPair, 1);
    await storage.storeKyberPreKey(lastResortKem, "aci");
  }

  let ecOneTimeKeys = await storage.getEcOneTimePreKeys("aci");

  if (serverStatus.available_ec_prekeys < PREKEY_REFILL_THRESHOLD) {
    const count = Math.max(
      0,
      ONE_TIME_KEY_TARGET - serverStatus.available_ec_prekeys,
    );

    if (count > 0) {
      const generated = await generateEcOneTimePreKeys(
        count,
        nextKeyId(ecOneTimeKeys, serverStatus.max_ec_prekey_id),
      );

      await storage.storeEcOneTimePreKeys(generated, "aci");
      ecOneTimeKeys = [...ecOneTimeKeys, ...generated];
    }
  }

  let kemOneTimeKeys = await storage.getKemOneTimePreKeys("aci");

  if (
    serverStatus.available_kem_one_time_prekeys <
    PREKEY_REFILL_THRESHOLD
  ) {
    const count = Math.max(
      0,
      ONE_TIME_KEY_TARGET -
        serverStatus.available_kem_one_time_prekeys,
    );

    if (count > 0) {
      const generated = await generateKemOneTimePreKeys(
        identityKeyPair,
        count,
        nextKeyId(
          kemOneTimeKeys,
          serverStatus.max_kem_one_time_prekey_id,
        ),
      );

      await storage.storeKemOneTimePreKeys(generated, "aci");
      kemOneTimeKeys = [...kemOneTimeKeys, ...generated];
    }
  }

  return {
    signedPreKey,
    lastResortKem,
    ecOneTimeKeys,
    kemOneTimeKeys,
  };
}

function publicPrekeyPayload(keys) {
  // Build each object field-by-field so privateKey is never sent to the relay.
  return [
    {
      type: "ecSignedPreKey",
      keyId: keys.signedPreKey.keyId,
      publicKey: keys.signedPreKey.publicKey,
      signature: keys.signedPreKey.signature,
    },
    {
      type: "kemLastResortPreKey",
      keyId: keys.lastResortKem.keyId,
      publicKey: keys.lastResortKem.publicKey,
      signature: keys.lastResortKem.signature,
    },
    ...keys.ecOneTimeKeys.map((key) => ({
      type: "ecPreKey",
      keyId: key.keyId,
      publicKey: key.publicKey,
    })),
    ...keys.kemOneTimeKeys.map((key) => ({
      type: "kemOneTimePreKey",
      keyId: key.keyId,
      publicKey: key.publicKey,
      signature: key.signature,
    })),
  ];
}

export async function setupChatAccount(username, password, createAccount) {
  const normalizedUsername = username.trim().toLowerCase();

  if (createAccount) {
    await relayRequest("/auth/register", {
      method: "POST",
      body: {
        username: normalizedUsername,
        password,
      },
    });
  }

  const tokenResponse = await relayRequest("/auth/token", {
    method: "POST",
    body: {
      username: normalizedUsername,
      password,
    },
  });

  const token = tokenResponse.access_token;
  if (!token) {
    throw new Error("The relay did not return an access token.");
  }

  const user = await relayRequest("/auth/me", { token });

  const boundUserId = localStorage.getItem(ACCOUNT_BINDING_KEY);
  if (boundUserId && boundUserId !== user.id) {
    throw new Error(
      "This browser profile already has local keys for another account. " +
        "Use a separate browser profile for each chat account.",
    );
  }

  localStorage.setItem(ACCOUNT_BINDING_KEY, user.id);

  const device = await relayRequest("/devices/register", {
    method: "POST",
    token,
    body: { device_type: "web" },
  });

  if (!activeSignalClient || activeUserId !== user.id) {
    activeStorage = await indexedDbStore();

    // No relay adapter is supplied here. This initializes the local protocol
    // identity only; messages cannot be sent yet.
    activeSignalClient = await createSignalProtocolClient({
      identity: {
        userId: user.id,
        deviceId: device.device_id,
      },
      adapters: {
        storage: activeStorage,
      },
      protocol: {
        postQuantum: "required",
        braid: "required",
      },
    });

    activeUserId = user.id;
  }

  const identityKeyPair = await activeStorage.getIdentityKey("aci");
  if (!identityKeyPair) {
    throw new Error("The SDK did not create a local identity key.");
  }

  const publicIdentity = createCompositeIdentityV1(identityKeyPair);
  const serverStatus = await relayRequest(
  "/users/me/prekeys/status?identity_type=aci",
  { token },
  );

  const localKeys = await ensureLocalPublicKeys(
  activeStorage,
  identityKeyPair,
  serverStatus,
  );

  await relayRequest("/devices/me/identity", {
    method: "PUT",
    token,
    body: {
      registrationId: identityKeyPair.registrationId,
      identityType: "aci",
      identity: {
        version: publicIdentity.version,
        x25519PublicKey: publicIdentity.x25519PublicKey,
        ed25519PublicKey: publicIdentity.ed25519PublicKey,
      },
    },
  });

  const keyUpload = await relayRequest("/devices/me/prekeys", {
    method: "POST",
    token,
    body: {
      identityType: "aci",
      keys: publicPrekeyPayload(localKeys),
    },
  });

  activeAccessToken = token;

  return {
    username: user.username,
    deviceId: device.device_id,
    totalPublicPrekeys: keyUpload.total_for_device,
  };
}

export function getActiveSignalClient() {
  return activeSignalClient;
}

export function getActiveAccessToken() {
  return activeAccessToken;
}
export function getActiveChatContext() {
  if (!activeSignalClient || !activeAccessToken || !activeUserId) {
    return null;
  }

  return {
    signal: activeSignalClient,
    storage: activeStorage,
    token: activeAccessToken,
    userId: activeUserId,
  };
}