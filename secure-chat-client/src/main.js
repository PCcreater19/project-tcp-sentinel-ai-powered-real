import "./style.css";
import { setupChatAccount } from "./e2ee_setup.js";
import {
  confirmPeerSafetyNumber,
  getPeerSafetyNumber,
  sendEncryptedMessage,
  startInboxPolling,
} from "./chat_transport.js";

const clientStatus = document.querySelector("#clientStatus");
const relayStatus = document.querySelector("#relayStatus");
const encryptionState = document.querySelector("#encryptionState");
const deviceIdStatus = document.querySelector("#deviceIdStatus");
const prekeyStatus = document.querySelector("#prekeyStatus");

const setupForm = document.querySelector("#setupForm");
const usernameInput = document.querySelector("#usernameInput");
const passwordInput = document.querySelector("#passwordInput");
const loginButton = document.querySelector("#loginButton");
const registerButton = document.querySelector("#registerButton");
const setupStatus = document.querySelector("#setupStatus");

const composerForm = document.querySelector("#composerForm");
const recipientInput = document.querySelector("#recipientUsername");
const messageInput = document.querySelector("#messageInput");
const sendButton = document.querySelector("#sendButton");
const conversation = document.querySelector("#conversationMessages");
const conversationTitle = document.querySelector("#conversationTitle");

const showSafetyNumberButton = document.querySelector(
  "#showSafetyNumberButton",
);
const confirmSafetyNumberButton = document.querySelector(
  "#confirmSafetyNumberButton",
);
const safetyNumberOutput = document.querySelector("#safetyNumberOutput");
const verificationStatus = document.querySelector("#verificationStatus");
const peerKeyStatus = document.querySelector("#peerKeyStatus");
const verificationBadge = document.querySelector(".verification-badge");

const snowToggle = document.querySelector("#snowToggle");
const snowCanvas = document.querySelector("#snowCanvas");

const requiredElements = [
  clientStatus,
  relayStatus,
  encryptionState,
  deviceIdStatus,
  prekeyStatus,
  setupForm,
  usernameInput,
  passwordInput,
  loginButton,
  registerButton,
  setupStatus,
  composerForm,
  recipientInput,
  messageInput,
  sendButton,
  conversation,
  conversationTitle,
  showSafetyNumberButton,
  confirmSafetyNumberButton,
  safetyNumberOutput,
  verificationStatus,
  peerKeyStatus,
  verificationBadge,
  snowToggle,
  snowCanvas,
];

if (requiredElements.some((element) => !element)) {
  throw new Error("Secure chat page is missing required elements.");
}

const SNOW_COOKIE = "tcp_sentinel_snow";
const SNOW_STORAGE_KEY = "tcp-sentinel-dashboard-snow-enabled";

let stopPolling = null;
let pendingPeer = null;
let accountReady = false;
let snowEnabled = false;
let snowFrame = null;
let snowflakes = [];
let snowContext = null;

function setSetupStatus(kind, message) {
  setupStatus.dataset.kind = kind;
  setupStatus.textContent = message;
}

function appendMessage(sender, text, direction) {
  conversation.querySelector(".empty-state")?.remove();

  const message = document.createElement("article");
  message.className = `chat-message chat-message-${direction}`;

  const heading = document.createElement("strong");
  heading.textContent = sender;

  const body = document.createElement("p");
  body.textContent = text;

  const timestamp = document.createElement("time");
  const now = new Date();
  timestamp.dateTime = now.toISOString();
  timestamp.textContent = now.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });

  message.append(heading, body, timestamp);
  conversation.append(message);
  conversation.scrollTop = conversation.scrollHeight;
}

function lockSending() {
  messageInput.disabled = true;
  sendButton.disabled = true;
  peerKeyStatus.textContent = "Not verified";
  verificationBadge.textContent = "Unverified";
  encryptionState.textContent = accountReady
    ? "Peer not verified"
    : "Not initialized";
}

async function runSetup(createAccount) {
  const username = usernameInput.value;
  const password = passwordInput.value;

  loginButton.disabled = true;
  registerButton.disabled = true;
  setSetupStatus("info", "Preparing local keys and relay connection…");

  try {
    const result = await setupChatAccount(username, password, createAccount);

    stopPolling?.();
    stopPolling = startInboxPolling({
      onMessage: ({ senderUsername, plaintext }) => {
        appendMessage(senderUsername, plaintext, "incoming");
      },
      onError: (error) => {
        clientStatus.textContent = "Mailbox issue";
        setSetupStatus("error", error.message);
      },
    });

    accountReady = true;
    recipientInput.disabled = false;
    showSafetyNumberButton.disabled = false;

    deviceIdStatus.textContent = `Device ${result.deviceId}`;
    prekeyStatus.textContent = `${result.totalPublicPrekeys} public keys published`;
    relayStatus.textContent = "Relay reached";
    relayStatus.className = "status-pill status-connected";

    lockSending();

    clientStatus.textContent = `Mailbox active for ${result.username}`;
    setSetupStatus(
      "success",
      "Account ready. Verify the peer safety number before sending.",
    );
  } catch (error) {
    clientStatus.textContent = "Setup incomplete";
    relayStatus.textContent = "Check relay connection";
    relayStatus.className = "status-pill status-neutral";
    setSetupStatus(
      "error",
      error instanceof Error ? error.message : "Account setup failed.",
    );
  } finally {
    passwordInput.value = "";
    loginButton.disabled = false;
    registerButton.disabled = false;
  }
}

function readCookie(name) {
  const prefix = `${name}=`;
  const entry = document.cookie
    .split("; ")
    .find((item) => item.startsWith(prefix));

  return entry ? decodeURIComponent(entry.slice(prefix.length)) : null;
}

function readSnowPreference() {
  const cookieValue = readCookie(SNOW_COOKIE);

  if (cookieValue !== null) {
    return ["1", "true", "on"].includes(cookieValue.toLowerCase());
  }

  try {
    const value = localStorage.getItem(SNOW_STORAGE_KEY);
    return value === "true" || value === "1";
  } catch {
    return false;
  }
}

function writeSnowPreference(enabled) {
  const securePart = location.protocol === "https:" ? "; Secure" : "";

  document.cookie =
    `${SNOW_COOKIE}=${enabled ? "1" : "0"}; ` +
    `Path=/; Max-Age=31536000; SameSite=Lax${securePart}`;

  try {
    localStorage.setItem(SNOW_STORAGE_KEY, String(enabled));
  } catch {
    // Cookie still provides cross-page preference sync.
  }
}

function updateSnowButton() {
  snowToggle.textContent = snowEnabled ? "Snow: On" : "Snow: Off";
  snowToggle.setAttribute("aria-pressed", String(snowEnabled));
}

function createSnowflakes() {
  const count = Math.min(100, Math.max(30, Math.round(window.innerWidth / 14)));

  snowflakes = Array.from({ length: count }, () => ({
    x: Math.random() * window.innerWidth,
    y: Math.random() * window.innerHeight,
    radius: Math.random() * 1.5 + 0.6,
    speed: Math.random() * 0.65 + 0.3,
    drift: Math.random() * 0.4 - 0.2,
    opacity: Math.random() * 0.4 + 0.2,
  }));
}

function resizeSnowCanvas() {
  const ratio = Math.min(window.devicePixelRatio || 1, 2);

  snowCanvas.width = Math.round(window.innerWidth * ratio);
  snowCanvas.height = Math.round(window.innerHeight * ratio);
  snowContext.setTransform(ratio, 0, 0, ratio, 0, 0);

  createSnowflakes();
}

function drawSnow() {
  if (!snowEnabled) return;

  snowContext.clearRect(0, 0, window.innerWidth, window.innerHeight);

  for (const flake of snowflakes) {
    snowContext.beginPath();
    snowContext.fillStyle = `rgba(232, 240, 247, ${flake.opacity})`;
    snowContext.arc(flake.x, flake.y, flake.radius, 0, Math.PI * 2);
    snowContext.fill();

    flake.y += flake.speed;
    flake.x += flake.drift;

    if (flake.y > window.innerHeight + 4) {
      flake.y = -4;
      flake.x = Math.random() * window.innerWidth;
    }

    if (flake.x < -4) flake.x = window.innerWidth + 4;
    if (flake.x > window.innerWidth + 4) flake.x = -4;
  }

  snowFrame = window.requestAnimationFrame(drawSnow);
}

function stopSnow() {
  if (snowFrame !== null) {
    window.cancelAnimationFrame(snowFrame);
    snowFrame = null;
  }

  snowContext.clearRect(0, 0, window.innerWidth, window.innerHeight);
}

function applySnowPreference(enabled) {
  snowEnabled = enabled;
  updateSnowButton();

  if (snowEnabled) {
    resizeSnowCanvas();

    if (snowFrame === null) {
      drawSnow();
    }
  } else {
    stopSnow();
  }
}

function initializeSnowfall() {
  snowContext = snowCanvas.getContext("2d");

  if (!snowContext) {
    snowToggle.disabled = true;
    return;
  }

  applySnowPreference(readSnowPreference());

  snowToggle.addEventListener("click", () => {
    const nextValue = !snowEnabled;
    writeSnowPreference(nextValue);
    applySnowPreference(nextValue);
  });

  window.addEventListener("resize", () => {
    if (snowEnabled) resizeSnowCanvas();
  });

  window.setInterval(() => {
    const sharedValue = readSnowPreference();

    if (sharedValue !== snowEnabled) {
      applySnowPreference(sharedValue);
    }
  }, 1000);
}

setupForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void runSetup(false);
});

registerButton.addEventListener("click", () => {
  void runSetup(true);
});

recipientInput.addEventListener("input", () => {
  const recipient = recipientInput.value.trim();
  conversationTitle.textContent = recipient || "Conversation";

  pendingPeer = null;
  safetyNumberOutput.textContent = "Not generated";
  verificationStatus.textContent = "Peer identity is unverified.";
  confirmSafetyNumberButton.disabled = true;

  if (accountReady) {
    showSafetyNumberButton.disabled = false;
  }

  lockSending();
});

showSafetyNumberButton.addEventListener("click", async () => {
  const recipient = recipientInput.value.trim();

  showSafetyNumberButton.disabled = true;
  confirmSafetyNumberButton.disabled = true;
  setSetupStatus(
    "info",
    "Loading the peer identity and calculating the code…",
  );

  try {
    pendingPeer = await getPeerSafetyNumber(recipient);
    safetyNumberOutput.textContent = pendingPeer.numeric;
    verificationStatus.textContent =
      `Compare this code with ${pendingPeer.username} using a trusted channel.`;
    confirmSafetyNumberButton.disabled = false;
    setSetupStatus(
      "info",
      "Confirm only after the other person independently shows the same code.",
    );
  } catch (error) {
    pendingPeer = null;
    safetyNumberOutput.textContent = "Could not generate code";
    setSetupStatus(
      "error",
      error instanceof Error ? error.message : "Verification code failed.",
    );
  } finally {
    showSafetyNumberButton.disabled = false;
  }
});

confirmSafetyNumberButton.addEventListener("click", async () => {
  if (!pendingPeer) {
    setSetupStatus("error", "Show the safety number first.");
    return;
  }

  confirmSafetyNumberButton.disabled = true;
  setSetupStatus("info", "Checking the peer identity again…");

  try {
    const result = await confirmPeerSafetyNumber(
      recipientInput.value,
      pendingPeer,
    );

    peerKeyStatus.textContent = "Verified";
    verificationBadge.textContent = "Verified";
    verificationBadge.classList.add("is-verified");
    encryptionState.textContent = "Peer verified; awaiting first send";
    verificationStatus.textContent =
      `${result.username}'s identity is verified on this browser.`;

    messageInput.disabled = false;
    sendButton.disabled = false;

    setSetupStatus(
      "success",
      "Peer verified. You can now send an encrypted message.",
    );
  } catch (error) {
    lockSending();
    setSetupStatus(
      "error",
      error instanceof Error ? error.message : "Verification failed.",
    );
  } finally {
    confirmSafetyNumberButton.disabled = false;
  }
});

composerForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const recipient = recipientInput.value.trim();
  const plaintext = messageInput.value;

  sendButton.disabled = true;
  setSetupStatus("info", "Encrypting and sending…");

  try {
    await sendEncryptedMessage(recipient, plaintext);
    appendMessage("You", plaintext.trim(), "outgoing");
    messageInput.value = "";

    encryptionState.textContent = "Encrypted message accepted";
    relayStatus.textContent = "Relay accepted message";
    relayStatus.className = "status-pill status-connected";

    setSetupStatus("success", "Encrypted message accepted by the relay.");
  } catch (error) {
    setSetupStatus(
      "error",
      error instanceof Error ? error.message : "Message could not be sent.",
    );
  } finally {
    sendButton.disabled = false;
  }
});

initializeSnowfall();