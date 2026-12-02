```javascript
import express from "express";
import crypto from "crypto";

const app = express();

const PORT = process.env.PORT || 3000;
const CHATWOOT_WEBHOOK_SECRET = process.env.CHATWOOT_WEBHOOK_SECRET;

// ============================================================
// CONFIGURATION
// ============================================================

const WORK_START_HOUR = 11; // 11:00 AM
const WORK_END_HOUR = 19;   // 7:00 PM
const SLA_WORKING_HOURS = 4;

// Pending escalation cases.
// IMPORTANT: This is intentionally in-memory for the pilot.
// We will move this to persistent storage before production.
const pendingCases = new Map();

// ============================================================
// EXPRESS RAW BODY + JSON
// ============================================================

app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = Buffer.from(buf);
    }
  })
);

// ============================================================
// HEALTH
// ============================================================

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

// ============================================================
// CHATWOOT SIGNATURE VERIFICATION
// ============================================================

function verifyChatwootSignature(req) {
  if (!CHATWOOT_WEBHOOK_SECRET) {
    console.error("CHATWOOT_WEBHOOK_SECRET is not configured");
    return false;
  }

  const timestamp = req.get("X-Chatwoot-Timestamp");
  const signature = req.get("X-Chatwoot-Signature");

  if (!timestamp || !signature || !req.rawBody) {
    return false;
  }

  const timestampSeconds = Number(timestamp);

  if (!Number.isFinite(timestampSeconds)) {
    return false;
  }

  // Reject requests older/newer than 5 minutes.
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (Math.abs(nowSeconds - timestampSeconds) > 300) {
    console.error("Rejected webhook: invalid timestamp");
    return false;
  }

  const signedPayload =
    `${timestamp}.${req.rawBody.toString("utf8")}`;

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

  return crypto.timingSafeEqual(
    receivedBuffer,
    expectedBuffer
  );
}

// ============================================================
// WORKING-HOUR SLA CALCULATION
// ============================================================

function isWorkingTime(date) {
  const hour = date.getHours();

  return hour >= WORK_START_HOUR && hour < WORK_END_HOUR;
}

function moveToNextWorkingPeriod(date) {
  const result = new Date(date);

  const hour = result.getHours();

  // Before working hours → today at 11 AM
  if (hour < WORK_START_HOUR) {
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  // At/after 7 PM → next day at 11 AM
  if (hour >= WORK_END_HOUR) {
    result.setDate(result.getDate() + 1);
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  return result;
}

function calculateWorkingDeadline(startDate, workingHours) {
  let current = new Date(startDate);

  let remainingMilliseconds =
    workingHours * 60 * 60 * 1000;

  while (remainingMilliseconds > 0) {
    // Move into working hours if currently outside them.
    if (!isWorkingTime(current)) {
      current = moveToNextWorkingPeriod(current);
      continue;
    }

    const endOfWorkingDay = new Date(current);
    endOfWorkingDay.setHours(WORK_END_HOUR, 0, 0, 0);

    const availableToday =
      endOfWorkingDay.getTime() - current.getTime();

    if (remainingMilliseconds <= availableToday) {
      current = new Date(
        current.getTime() + remainingMilliseconds
      );

      remainingMilliseconds = 0;
    } else {
      remainingMilliseconds -= availableToday;

      // Move to next working day.
      current = new Date(endOfWorkingDay);
      current.setDate(current.getDate() + 1);
      current.setHours(WORK_START_HOUR, 0, 0, 0);
    }
  }

  return current;
}

// ============================================================
// CASE MANAGEMENT
// ============================================================

function createPendingCase({
  conversationId,
  messageId,
  content,
  createdAt,
  contactName
}) {
  const startTime = new Date(createdAt);

  const deadline = calculateWorkingDeadline(
    startTime,
    SLA_WORKING_HOURS
  );

  const caseData = {
    conversationId,
    messageId,
    content,
    contactName,
    createdAt: startTime.toISOString(),
    deadline: deadline.toISOString(),
    status: "pending",
    createdAtSystem: new Date().toISOString()
  };

  pendingCases.set(String(conversationId), caseData);

  console.log("\n----------------------------------------");
  console.log("NEW SLA CASE");
  console.log("----------------------------------------");
  console.log("Conversation:", conversationId);
  console.log("Message:", messageId);
  console.log("Client:", contactName || "Unknown");
  console.log("Received:", startTime.toISOString());
  console.log("SLA deadline:", deadline.toISOString());
  console.log("Status: PENDING");
  console.log("----------------------------------------\n");

  return caseData;
}

function resolvePendingCase(conversationId, messageId) {
  const key = String(conversationId);

  const existingCase = pendingCases.get(key);

  if (!existingCase) {
    console.log(
      `Staff reply received for conversation ${conversationId}, but no pending SLA case exists.`
    );

    return;
  }

  existingCase.status = "responded";
  existingCase.respondedAt = new Date().toISOString();
  existingCase.responseMessageId = messageId;

  pendingCases.delete(key);

  console.log("\n----------------------------------------");
  console.log("SLA CASE RESOLVED");
  console.log("----------------------------------------");
  console.log("Conversation:", conversationId);
  console.log("Original message:", existingCase.messageId);
  console.log("Staff reply:", messageId);
  console.log("Status: RESPONDED");
  console.log("----------------------------------------\n");
}

// ============================================================
// SLA MONITOR
// ============================================================

function checkPendingCases() {
  const now = new Date();

  for (const [conversationId, caseData] of pendingCases) {
    if (caseData.status !== "pending") {
      continue;
    }

    const deadline = new Date(caseData.deadline);

    if (now >= deadline) {
      caseData.status = "escalation_due";

      console.log("\n========================================");
      console.log("!!! ESCALATION DUE !!!");
      console.log("========================================");
      console.log("Conversation:", conversationId);
      console.log("Message:", caseData.messageId);
      console.log("Client:", caseData.contactName || "Unknown");
      console.log("Received:", caseData.createdAt);
      console.log("Deadline:", caseData.deadline);
      console.log("Status: ESCALATION_DUE");
      console.log("========================================\n");

      // IMPORTANT:
      // No WhatsApp alert yet.
      // This will be added after the SLA calculation
      // is fully tested.
    }
  }
}

// Check pending cases every 30 seconds.
setInterval(checkPendingCases, 30 * 1000);

// ============================================================
// CHATWOOT WEBHOOK
// ============================================================

app.post("/webhooks/chatwoot", (req, res) => {
  if (!verifyChatwootSignature(req)) {
    console.error("❌ INVALID CHATWOOT WEBHOOK SIGNATURE");

    return res.status(401).json({
      received: false,
      error: "Invalid webhook signature"
    });
  }

  const payload = req.body;

  if (payload.event !== "message_created") {
    return res.status(200).json({
      received: true,
      ignored: true
    });
  }

  const messageType = payload.message_type;

  const message = payload.message || {};

  const conversation =
    payload.conversation || {};

  const sender =
    payload.sender || {};

  const conversationId =
    conversation.id || message.conversation_id;

  const messageId =
    payload.id || message.id;

  const content =
    payload.content ||
    message.content ||
    "";

  const attachments =
    message.attachments ||
    payload.attachments ||
    [];

  // ----------------------------------------------------------
  // CLIENT MESSAGE
  // ----------------------------------------------------------

  if (messageType === "incoming") {
    console.log("\n========== CLIENT MESSAGE ==========");
    console.log("Conversation:", conversationId);
    console.log("Message:", messageId);
    console.log("Content:", content);
    console.log("Attachments:", attachments.length);
    console.log("Sender type:", sender.type || "unknown");

    const contactName =
      sender.name ||
      "Unknown";

    // For now EVERY incoming message creates an SLA case.
    // Later AI classification will decide whether an SLA
    // should actually be started.
    createPendingCase({
      conversationId,
      messageId,
      content,
      createdAt:
        payload.created_at ||
        new Date().toISOString(),
      contactName
    });

    console.log("====================================\n");
  }

  // ----------------------------------------------------------
  // STAFF REPLY
  // ----------------------------------------------------------

  else if (messageType === "outgoing") {
    console.log("\n========== STAFF REPLY ==========");
    console.log("Conversation:", conversationId);
    console.log("Message:", messageId);
    console.log("Content:", content);
    console.log(
      "Sender:",
      sender.name || "Unknown"
    );
    console.log("=================================\n");

    resolvePendingCase(
      conversationId,
      messageId
    );
  }

  return res.status(200).json({
    received: true
  });
});

// ============================================================
// START SERVER
// ============================================================

app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `Chatwoot escalation service running on port ${PORT}`
  );

  console.log(
    `Working hours: ${WORK_START_HOUR}:00-${WORK_END_HOUR}:00`
  );

  console.log(
    `SLA: ${SLA_WORKING_HOURS} working hours`
  );
});
```
