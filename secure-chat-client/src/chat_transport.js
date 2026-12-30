import { ProtocolAddress } from "@open-e2ee/signal-protocol-sdk";
import {
  compositeIdentitiesEqual,
  createCompositeIdentityV1,
  deriveIdentityCommitment,
} from "@open-e2ee/signal-protocol-sdk/keys";
import { generateCompositeSafetyNumber } from "@open-e2ee/signal-protocol-sdk/safety";
import { getActiveChatContext } from "./e2ee_setup.js";

const RELAY_URL =
  import.meta.env.VITE_CHAT_RELAY_URL ?? "http://127.0.0.1:8010";

function isRetryableStatus(status) {
  return (
    status === 408 ||
    status === 425 ||
    status === 429 ||
    status >= 500
  );
}

function retryDelay(attempt) {
  const base = Math.min(500 * 2 ** attempt, 4000);
  return base + Math.floor(Math.random() * 250);
}

function sleep(milliseconds) {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}

async function relayRequest(
  path,
  {
    method = "GET",
    token,
    body,
    retries = 0,
    timeoutMs = 10000,
  } = {},
) {
  const headers = {};

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  for (let attempt = 0; ; attempt += 1) {
    const controller = new AbortController();
    const timeoutId = window.setTimeout(
      () => controller.abort(),
      timeoutMs,
    );

    try {
      const response = await fetch(`${RELAY_URL}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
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

        const error = new Error(message);
        error.status = response.status;

        if (attempt >= retries || !isRetryableStatus(response.status)) {
          throw error;
        }

        await sleep(retryDelay(attempt));
        continue;
      }

      return payload;
    } catch (error) {
      const canRetry =
        error.status === undefined || isRetryableStatus(error.status);

      if (attempt >= retries || !canRetry) {
        throw error;
      }

      await sleep(retryDelay(attempt));
    } finally {
      window.clearTimeout(timeoutId);
    }
  }
}

async function fetchPublicIdentity(username, token) {
  const peer = await relayRequest(
    `/users/${encodeURIComponent(username)}/identity`,
    { token },
  );

  return {
    username: username.toLowerCase(),
    userId: peer.userId,
    deviceId: peer.deviceId,
    identity: peer.identity,
  };
}
function verifiedPeerCacheKey(context, username) {
  return `tcp-sentinel-verified-peer-v1:${context.userId}:${username}`;
}

function rememberVerifiedPeer(context, peer) {
  localStorage.setItem(
    verifiedPeerCacheKey(context, peer.username),
    JSON.stringify({
      userId: peer.userId,
      deviceId: peer.deviceId,
    }),
  );
}

function readVerifiedPeer(context, username) {
  const raw = localStorage.getItem(
    verifiedPeerCacheKey(context, username),
  );

  if (!raw) {
    return null;
  }

  try {
    const peer = JSON.parse(raw);

    if (
      typeof peer.userId === "string" &&
      Number.isInteger(peer.deviceId) &&
      peer.deviceId >= 1
    ) {
      return peer;
    }
  } catch {
    return null;
  }

  return null;
}

function isTemporaryRelayError(error) {
  return (
    error.status === undefined ||
    error.status === 408 ||
    error.status === 425 ||
    error.status === 429 ||
    error.status >= 500
  );
}

export async function getPeerSafetyNumber(username) {
  const context = getActiveChatContext();

  if (!context) {
    throw new Error("Sign in before checking a peer identity.");
  }

  const normalizedUsername = username.trim().toLowerCase();
  if (!normalizedUsername) {
    throw new Error("Enter the peer's username first.");
  }

  const peer = await fetchPublicIdentity(normalizedUsername, context.token);
  const address = ProtocolAddress.create(peer.userId, peer.deviceId);

  // Pin first contact as TOFU. A later change is reported and never accepted
  // automatically by this screen.
  const change = await context.storage.saveContactIdentity(
    address,
    peer.identity,
    "aci",
  );

  if (change === "changed" || change === "rollback") {
    throw new Error(
      "This peer identity changed. Stop and verify the change through a trusted channel.",
    );
  }

  const localKeyPair = await context.storage.getIdentityKey("aci");
  if (!localKeyPair) {
    throw new Error("Local identity key is missing. Set up this browser again.");
  }

  const localIdentity = createCompositeIdentityV1(localKeyPair);
  const safetyNumber = generateCompositeSafetyNumber(
    localIdentity,
    peer.identity,
    context.userId,
    peer.userId,
    "aci",
  );

  return {
    username: peer.username,
    userId: peer.userId,
    deviceId: peer.deviceId,
    identity: peer.identity,
    numeric: safetyNumber.numeric,
  };
}

export async function confirmPeerSafetyNumber(username, expectedPeer) {
  const context = getActiveChatContext();

  if (!context) {
    throw new Error("Sign in before confirming a peer identity.");
  }

  const normalizedUsername = username.trim().toLowerCase();
  if (normalizedUsername !== expectedPeer.username) {
    throw new Error("The selected peer changed. Show the safety number again.");
  }

  // Re-fetch and compare the exact identity that was displayed.
  const currentPeer = await fetchPublicIdentity(
    normalizedUsername,
    context.token,
  );

  if (
    currentPeer.userId !== expectedPeer.userId ||
    currentPeer.deviceId !== expectedPeer.deviceId ||
    !compositeIdentitiesEqual(currentPeer.identity, expectedPeer.identity)
  ) {
    throw new Error(
      "Peer identity changed after display. Do not confirm this safety number.",
    );
  }

  const address = ProtocolAddress.create(
    currentPeer.userId,
    currentPeer.deviceId,
  );
  const pinned = await context.storage.getContactIdentity(address, "aci");

  if (!pinned || !compositeIdentitiesEqual(pinned.identity, currentPeer.identity)) {
    throw new Error(
      "The displayed identity is not the locally pinned identity. Do not confirm.",
    );
  }

  await context.storage.verifyContactIdentity(
    address,
    currentPeer.identity,
    "aci",
    deriveIdentityCommitment(currentPeer.identity),
  );
  rememberVerifiedPeer(context, currentPeer);

  return { username: normalizedUsername };
}

async function requireVerifiedPeer(context, username) {
  let peer;

  try {
    peer = await fetchPublicIdentity(username, context.token);
  } catch (error) {
    const cached = readVerifiedPeer(context, username);

    if (!cached || !isTemporaryRelayError(error)) {
      throw error;
    }

    const address = ProtocolAddress.create(
      cached.userId,
      cached.deviceId,
    );
    const pinned = await context.storage.getContactIdentity(address, "aci");

    if (!pinned || pinned.trustState !== "VERIFIED") {
      throw new Error(
        "Peer verification is unavailable while the relay is offline.",
      );
    }

    if (!(await context.signal.hasSession(address))) {
      throw new Error(
        "Relay is offline. A new chat session needs a connection.",
      );
    }

    return {
      username,
      userId: cached.userId,
      deviceId: cached.deviceId,
      identity: pinned.identity,
    };
  }

  const address = ProtocolAddress.create(peer.userId, peer.deviceId);
  const pinned = await context.storage.getContactIdentity(address, "aci");

  if (!pinned || pinned.trustState !== "VERIFIED") {
    throw new Error(
      "Verify this peer's safety number before sending a message.",
    );
  }

  if (!compositeIdentitiesEqual(pinned.identity, peer.identity)) {
    throw new Error(
      "Peer identity changed. Stop sending and verify it again out of band.",
    );
  }

  rememberVerifiedPeer(context, peer);
  return peer;
}
const OUTBOX_LIMIT = 20;
let outboxDrainPromise = null;

function outboxStorageKey(userId) {
  return `tcp-sentinel-chat-outbox-v1:${userId}`;
}

function readOutbox(userId) {
  const raw = localStorage.getItem(outboxStorageKey(userId));
  if (!raw) {
    return [];
  }

  const items = JSON.parse(raw);
  if (!Array.isArray(items)) {
    throw new Error("Saved message queue is invalid. Do not clear browser data.");
  }

  return items;
}

function writeOutbox(userId, items) {
  const serialized = JSON.stringify(items);

  if (serialized.length > 1_800_000) {
    throw new Error("Local encrypted message queue is full.");
  }

  localStorage.setItem(outboxStorageKey(userId), serialized);
}

function removeOutboxItem(userId, clientMessageId) {
  const remaining = readOutbox(userId).filter(
    (item) => item.clientMessageId !== clientMessageId,
  );
  writeOutbox(userId, remaining);
}

async function deliverQueuedItem(context, item) {
  return relayRequest(
    "/messages/send",
    {
      method: "POST",
      token: context.token,
      retries: 3,
      body: {
        recipient_username: item.recipientUsername,
        client_message_id: item.clientMessageId,
        ciphertext: item.ciphertext,
      },
    },
  );
}

export async function sendEncryptedMessage(recipientUsername, plaintext) {
  const context = getActiveChatContext();

  if (!context) {
    throw new Error("Sign in and publish your keys before sending.");
  }

  const recipient = recipientUsername.trim().toLowerCase();
  const message = plaintext.trim();

  if (!recipient) {
    throw new Error("Enter the recipient's username.");
  }

  if (!message) {
    throw new Error("Enter a message.");
  }

  const verifiedPeer = await requireVerifiedPeer(context, recipient);
  const remoteAddress = ProtocolAddress.create(
    verifiedPeer.userId,
    verifiedPeer.deviceId,
  );

  // Fetch a one-time prekey bundle only when a session does not exist.
  if (!(await context.signal.hasSession(remoteAddress))) {
    const bundle = await relayRequest(
      `/users/${encodeURIComponent(recipient)}/devices/${verifiedPeer.deviceId}/prekey-bundle`,
      { token: context.token },
    );

    if (
      bundle.userId !== verifiedPeer.userId ||
      !compositeIdentitiesEqual(bundle.identity, verifiedPeer.identity)
    ) {
      throw new Error(
        "The prekey bundle identity differs from the verified identity.",
      );
    }

    await context.signal.establishSession(remoteAddress, bundle);
  }

  const ciphertext = await context.signal.encryptMessage(
    remoteAddress,
    message,
  );

  const item = {
    clientMessageId: crypto.randomUUID(),
    recipientUsername: recipient,
    ciphertext,
    queuedAt: new Date().toISOString(),
  };

  const currentQueue = readOutbox(context.userId);
  if (currentQueue.length >= OUTBOX_LIMIT) {
    throw new Error(
      "The local encrypted message queue is full. Reconnect and retry.",
    );
  }

  // Save ciphertext before network delivery so retry uses the exact same
  // Signal ciphertext and message ID. Plaintext is never saved here.
  writeOutbox(context.userId, [...currentQueue, item]);

  const result = await retryPendingMessages();
  const delivered = result.delivered.find(
    (entry) => entry.clientMessageId === item.clientMessageId,
  );

  if (delivered) {
    return delivered.response;
  }

  const rejected = result.rejected.find(
    (entry) => entry.clientMessageId === item.clientMessageId,
  );

  if (rejected) {
    throw rejected.error;
  }

  throw new Error(
    "Message is encrypted and saved locally. Delivery is pending; it will retry when the relay is reachable.",
  );
}

export async function retryPendingMessages() {
  const context = getActiveChatContext();

  if (!context) {
    return { sent: 0, pending: 0, delivered: [], rejected: [] };
  }

  if (outboxDrainPromise) {
    return outboxDrainPromise;
  }

  outboxDrainPromise = (async () => {
    const queue = readOutbox(context.userId);
    const delivered = [];
    const rejected = [];

    for (const item of queue) {
      try {
        const response = await deliverQueuedItem(context, item);
        removeOutboxItem(context.userId, item.clientMessageId);
        delivered.push({
          clientMessageId: item.clientMessageId,
          response,
        });
      } catch (error) {
        const status = error.status;
        const isPermanentClientError =
          status >= 400 &&
          status < 500 &&
          ![401, 408, 425, 429].includes(status);

        if (isPermanentClientError) {
          removeOutboxItem(context.userId, item.clientMessageId);
          rejected.push({
            clientMessageId: item.clientMessageId,
            error,
          });
          continue;
        }

        // Leave the item stored. The next poll or reconnect will retry it.
        break;
      }
    }

    return {
      sent: delivered.length,
      pending: readOutbox(context.userId).length,
      delivered,
      rejected,
    };
  })();

  try {
    return await outboxDrainPromise;
  } finally {
    outboxDrainPromise = null;
  }
}

export function startInboxPolling({
  onMessage,
  onError,
  intervalMs = 2000,
}) {
  const context = getActiveChatContext();

  if (!context) {
    throw new Error("Sign in and publish your keys before receiving.");
  }

  let stopped = false;
  let timerId = null;
  let pollInProgress = false;
  let consecutiveFailures = 0;
  const pendingDecryptions = new Map();

  async function poll() {
    if (stopped || pollInProgress) {
      return;
    }

    pollInProgress = true;
    let nextDelay = intervalMs;

    try {
      const envelopes = await relayRequest(
        "/messages/inbox?limit=50",
        {
          token: context.token,
          retries: 2,
        },
      );

      consecutiveFailures = 0;

      // Retry queued encrypted sends after the relay responds successfully.
      void retryPendingMessages().catch((error) => {
        onError(
          error instanceof Error
            ? error
            : new Error("Could not retry queued messages."),
        );
      });

      for (const envelope of envelopes) {
        if (stopped) {
          break;
        }

        try {
          let cached = pendingDecryptions.get(envelope.message_id);

          if (!cached) {
            const senderAddress = ProtocolAddress.create(
              envelope.sender_user_id,
              envelope.sender_device_id,
            );

            const plaintext = await context.signal.decryptMessage(
              senderAddress,
              envelope.ciphertext,
            );

            cached = { plaintext, displayed: false };
            pendingDecryptions.set(envelope.message_id, cached);
          }

          if (!cached.displayed) {
            onMessage({
              senderUsername: envelope.sender_username,
              plaintext: cached.plaintext,
            });
            cached.displayed = true;
          }

          await relayRequest(
            `/messages/${encodeURIComponent(envelope.message_id)}/ack`,
            {
              method: "POST",
              token: context.token,
              retries: 3,
            },
          );

          pendingDecryptions.delete(envelope.message_id);
        } catch (error) {
          onError(
            error instanceof Error
              ? error
              : new Error("Could not process an inbox message."),
          );
        }
      }
    } catch (error) {
      consecutiveFailures += 1;
      nextDelay = Math.min(
        intervalMs * 2 ** Math.min(consecutiveFailures, 4),
        30000,
      );

      onError(
        error instanceof Error
          ? error
          : new Error("Could not contact the relay."),
      );
    } finally {
      pollInProgress = false;

      if (!stopped) {
        timerId = window.setTimeout(poll, nextDelay);
      }
    }
  }

  function onOnline() {
    void retryPendingMessages();
    void poll();
  }

  window.addEventListener("online", onOnline);
  void poll();

  return () => {
    stopped = true;
    window.removeEventListener("online", onOnline);

    if (timerId !== null) {
      window.clearTimeout(timerId);
    }
  };
}