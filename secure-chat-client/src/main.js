import "./style.css";
import { setupChatAccount } from "./e2ee_setup.js";
import {
  confirmPeerSafetyNumber,
  getPeerSafetyNumber,
  sendEncryptedMessage,
  startInboxPolling,
} from "./chat_transport.js";

const clientStatus = document.querySelector("#clientStatus");
const encryptionState = document.querySelector("#encryptionState");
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

if (
  !clientStatus ||
  !encryptionState ||
  !setupForm ||
  !usernameInput ||
  !passwordInput ||
  !loginButton ||
  !registerButton ||
  !setupStatus ||
  !composerForm ||
  !recipientInput ||
  !messageInput ||
  !sendButton ||
  !conversation ||
  !conversationTitle ||
  !showSafetyNumberButton ||
  !confirmSafetyNumberButton ||
  !safetyNumberOutput ||
  !verificationStatus ||
  !peerKeyStatus ||
  !verificationBadge
) {
  throw new Error("Secure chat page is missing required elements.");
}

let stopPolling = null;
let pendingPeer = null;
let accountReady = false;

clientStatus.textContent = "Waiting for account setup";
encryptionState.textContent = "Not initialized";

function appendMessage(sender, text, direction) {
  conversation.querySelector(".empty-state")?.remove();

  const message = document.createElement("article");
  message.className = `chat-message chat-message-${direction}`;

  const heading = document.createElement("strong");
  heading.textContent = sender;

  const body = document.createElement("p");
  body.textContent = text;

  message.append(heading, body);
  conversation.append(message);
  conversation.scrollTop = conversation.scrollHeight;
}

function lockSending() {
  messageInput.disabled = true;
  sendButton.disabled = true;
  peerKeyStatus.textContent = "Not verified";
  verificationBadge.textContent = "Unverified";
  encryptionState.textContent = "Peer unverified";
}

async function runSetup(createAccount) {
  const username = usernameInput.value;
  const password = passwordInput.value;

  loginButton.disabled = true;
  registerButton.disabled = true;
  setupStatus.dataset.kind = "info";
  setupStatus.textContent = "Preparing local keys and relay connection…";

  try {
    const result = await setupChatAccount(username, password, createAccount);

    stopPolling?.();
    stopPolling = startInboxPolling({
      onMessage: ({ senderUsername, plaintext }) => {
        appendMessage(senderUsername, plaintext, "incoming");
      },
      onError: (error) => {
        setupStatus.dataset.kind = "error";
        setupStatus.textContent = error.message;
      },
    });

    accountReady = true;
    recipientInput.disabled = false;
    showSafetyNumberButton.disabled = false;
    lockSending();

    clientStatus.textContent = `Mailbox active for ${result.username}`;
    setupStatus.dataset.kind = "success";
    setupStatus.textContent =
      "Account ready. Verify the peer safety number before sending.";
  } catch (error) {
    clientStatus.textContent = "Setup did not finish";
    setupStatus.dataset.kind = "error";
    setupStatus.textContent =
      error instanceof Error ? error.message : "Account setup failed.";
  } finally {
    passwordInput.value = "";
    loginButton.disabled = false;
    registerButton.disabled = false;
  }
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
  setupStatus.dataset.kind = "info";
  setupStatus.textContent = "Loading the peer identity and calculating the code…";

  try {
    pendingPeer = await getPeerSafetyNumber(recipient);
    safetyNumberOutput.textContent = pendingPeer.numeric;
    verificationStatus.textContent =
      `Compare this code with ${pendingPeer.username} using a trusted channel.`;
    confirmSafetyNumberButton.disabled = false;
    setupStatus.dataset.kind = "info";
    setupStatus.textContent =
      "Only confirm after the other person independently shows the same code.";
  } catch (error) {
    pendingPeer = null;
    safetyNumberOutput.textContent = "Could not generate code";
    setupStatus.dataset.kind = "error";
    setupStatus.textContent =
      error instanceof Error ? error.message : "Verification code failed.";
  } finally {
    showSafetyNumberButton.disabled = false;
  }
});

confirmSafetyNumberButton.addEventListener("click", async () => {
  if (!pendingPeer) {
    setupStatus.dataset.kind = "error";
    setupStatus.textContent = "Show the safety number first.";
    return;
  }

  confirmSafetyNumberButton.disabled = true;
  setupStatus.dataset.kind = "info";
  setupStatus.textContent = "Checking the peer identity again…";

  try {
    const result = await confirmPeerSafetyNumber(
      recipientInput.value,
      pendingPeer,
    );

    peerKeyStatus.textContent = "Verified";
    verificationBadge.textContent = "Verified";
    encryptionState.textContent = "Peer verified";
    verificationStatus.textContent =
      `${result.username}'s identity is verified on this browser.`;

    messageInput.disabled = false;
    sendButton.disabled = false;

    setupStatus.dataset.kind = "success";
    setupStatus.textContent =
      "Peer verified. Sending is enabled for this conversation.";
  } catch (error) {
    lockSending();
    setupStatus.dataset.kind = "error";
    setupStatus.textContent =
      error instanceof Error ? error.message : "Verification failed.";
  } finally {
    confirmSafetyNumberButton.disabled = false;
  }
});

composerForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const recipient = recipientInput.value.trim();
  const plaintext = messageInput.value;

  sendButton.disabled = true;
  setupStatus.dataset.kind = "info";
  setupStatus.textContent = "Encrypting and sending…";

  try {
    await sendEncryptedMessage(recipient, plaintext);
    appendMessage("You", plaintext.trim(), "outgoing");
    messageInput.value = "";
    setupStatus.dataset.kind = "success";
    setupStatus.textContent = "Encrypted message accepted by the relay.";
  } catch (error) {
    setupStatus.dataset.kind = "error";
    setupStatus.textContent =
      error instanceof Error ? error.message : "Message could not be sent.";
  } finally {
    sendButton.disabled = false;
  }
});