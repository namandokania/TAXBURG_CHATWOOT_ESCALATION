import express from "express";
import crypto from "crypto";

const app = express();

const PORT = process.env.PORT || 3000;
const CHATWOOT_WEBHOOK_SECRET = process.env.CHATWOOT_WEBHOOK_SECRET;

// Capture raw request body so Chatwoot HMAC signature can be verified.
app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = Buffer.from(buf);
    }
  })
);

// --------------------------------------------------
// HEALTH
// --------------------------------------------------

app.get("/", (req, res) => {
  res.json({
    status: "ok",
    service: "Chatwoot AI Escalation",
    time: new Date().toISOString()
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "healthy"
  });
});

// --------------------------------------------------
// CHATWOOT WEBHOOK SIGNATURE VERIFICATION
// --------------------------------------------------

function verifyChatwootSignature(req) {
  if (!CHATWOOT_WEBHOOK_SECRET) {
    console.error("CHATWOOT_WEBHOOK_SECRET is not configured");
    return false;
  }

  const timestamp = req.get("X-Chatwoot-Timestamp");
  const signature = req.get("X-Chatwoot-Signature");

  if (!timestamp || !signature || !req.rawBody) {
    console.error("Missing Chatwoot signature headers or raw body");
    return false;
  }

  // Prevent replay of old webhook requests.
  const timestampSeconds = Number(timestamp);

  if (!Number.isFinite(timestampSeconds)) {
    console.error("Invalid Chatwoot timestamp");
    return false;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);

  if (Math.abs(nowSeconds - timestampSeconds) > 300) {
    console.error("Chatwoot webhook timestamp is too old/new");
    return false;
  }

  const signedPayload = `${timestamp}.${req.rawBody.toString("utf8")}`;

  const expectedSignature =
    "sha256=" +
    crypto
      .createHmac("sha256", CHATWOOT_WEBHOOK_SECRET)
      .update(signedPayload)
      .digest("hex");

  const receivedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expectedSignature);

  if (receivedBuffer.length !== expectedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(receivedBuffer, expectedBuffer);
}

// --------------------------------------------------
// CHATWOOT WEBHOOK
// --------------------------------------------------

app.post("/webhooks/chatwoot", (req, res) => {
  console.log("\n========== CHATWOOT WEBHOOK ==========");

  // Verify webhook came from Chatwoot.
  if (!verifyChatwootSignature(req)) {
    console.error("❌ INVALID CHATWOOT WEBHOOK SIGNATURE");
    console.log("======================================\n");

    return res.status(401).json({
      received: false,
      error: "Invalid webhook signature"
    });
  }

  const payload = req.body;

  console.log("✅ Chatwoot signature verified");

  console.log("Event:", payload.event);

  // Chatwoot webhook payload
  const message = payload.message || {};
  const conversation = payload.conversation || {};
  const sender = payload.sender || {};

  console.log("Message ID:", message.id || payload.id || null);
  console.log("Message type:", message.message_type || payload.message_type || null);
  console.log("Content:", message.content || payload.content || null);

  console.log("Conversation ID:", conversation.id || null);

  console.log(
    "Sender:",
    sender.name || sender.email || sender.phone_number || sender.id || null
  );

  // Attachments / media
  const attachments =
    message.attachments ||
    payload.attachments ||
    [];

  console.log("Attachments:", attachments.length);

  if (attachments.length > 0) {
    console.log(
      "Attachment details:",
      JSON.stringify(attachments, null, 2)
    );
  }

  // Useful for debugging the exact Chatwoot structure.
  console.log(
    "Full payload:",
    JSON.stringify(payload, null, 2)
  );

  console.log("======================================\n");

  // IMPORTANT:
  // We are NOT sending any reply to the client.
  // We are only acknowledging the webhook.

  return res.status(200).json({
    received: true
  });
});

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `Chatwoot escalation service running on port ${PORT}`
  );
});
