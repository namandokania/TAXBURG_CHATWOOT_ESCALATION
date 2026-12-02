import express from "express";
import crypto from "crypto";

const app = express();
const PORT = process.env.PORT || 3000;

const CHATWOOT_WEBHOOK_SECRET = process.env.CHATWOOT_WEBHOOK_SECRET;

// ============================================================
// SLA CONFIGURATION
// ============================================================

const WORK_START_HOUR = 11; // 11:00 AM
const WORK_END_HOUR = 19;   // 7:00 PM
const SLA_WORKING_HOURS = 4;

// Pilot-only in-memory storage.
// This will later be replaced by persistent database storage.
const pendingCases = new Map();

// ============================================================
// EXPRESS CONFIGURATION
// ============================================================

app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = Buffer.from(buf);
    }
  })
);

// ============================================================
// HEALTH / STATUS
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
// CHATWOOT WEBHOOK SIGNATURE VERIFICATION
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

  const nowSeconds = Math.floor(Date.now() / 1000);

  // Reject requests older/newer than 5 minutes
  if (Math.abs(nowSeconds - timestampSeconds) > 300) {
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
// WORKING HOURS
// ============================================================

function isWorkingTime(date) {
  const hour = date.getHours();

  return (
    hour >= WORK_START_HOUR &&
    hour < WORK_END_HOUR
  );
}

// Move a timestamp into the next working period.
function moveToNextWorkingPeriod(date) {
  const result = new Date(date);

  const hour = result.getHours();

  // Before 11 AM → today at 11 AM
  if (hour < WORK_START_HOUR) {
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  // At or after 7 PM → next day at 11 AM
  if (hour >= WORK_END_HOUR) {
    result.setDate(result.getDate() + 1);
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  return result;
}

// ============================================================
// WORKING-HOUR SLA CALCULATION
// ============================================================

function calculateWorkingDeadline(startDate, workingHours) {
  let current = new Date(startDate);

  let remainingMilliseconds =
    workingHours * 60 * 60 * 1000;

  while (remainingMilliseconds > 0) {

    // If outside working hours, jump to next working period.
    if (!isWorkingTime(current)) {
      current = moveToNextWorkingPeriod(current);
      continue;
    }

    // End of today's working period
    const endOfWorkingDay = new Date(current);

    endOfWorkingDay.setHours(
      WORK_END_HOUR,
      0,
      0,
      0
    );

    const availableToday =
      endOfWorkingDay.getTime() -
      current.getTime();

    // SLA finishes today
    if (remainingMilliseconds <= availableToday) {
      current = new Date(
        current.getTime() +
        remainingMilliseconds
      );

      remainingMilliseconds = 0;

      break;
    }

    // Consume today's remaining working time.
    remainingMilliseconds -= availableToday;

    // Move to next working day at 11 AM.
    current = new Date(endOfWorkingDay);

    current.setDate(
      current.getDate() + 1
    );

    current.setHours(
      WORK_START_HOUR,
      0,
      0,
      0
    );
  }

  return current;
}

// ============================================================
// CREATE SLA CASE
// ============================================================

function createPendingCase({
  conversationId,
  messageId,
  content,
  createdAt,
  contactName,
  attachments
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
    attachments: attachments || [],

    createdAt: startTime.toISOString(),

    deadline: deadline.toISOString(),

    status: "pending",

    createdAtSystem:
      new Date().toISOString()
  };

  const key = String(conversationId);

  pendingCases.set(key, caseData);

  console.log("");
  console.log("========== NEW SLA CASE ==========");
  console.log("Conversation:", conversationId);
  console.log("Message ID:", messageId);
  console.log("Contact:", contactName || "Unknown");
  console.log("Created:", caseData.createdAt);
  console.log("Deadline:", caseData.deadline);
  console.log(
    "Attachments:",
    caseData.attachments.length
  );
  console.log("Status:", caseData.status);
  console.log("==================================");
  console.log("");

  return caseData;
}

// ============================================================
// RESOLVE SLA CASE
// ============================================================

function resolvePendingCase(
  conversationId,
  messageId
) {
  const key = String(conversationId);

  const existingCase =
    pendingCases.get(key);

  if (!existingCase) {
    console.log(
      `No pending SLA case for conversation ${conversationId}`
    );

    return;
  }

  existingCase.status = "responded";

  existingCase.respondedAt =
    new Date().toISOString();

  existingCase.responseMessageId =
    messageId;

  pendingCases.delete(key);

  console.log("");
  console.log("========== SLA CASE RESOLVED ==========");
  console.log("Conversation:", conversationId);
  console.log(
    "Original message:",
    existingCase.messageId
  );
  console.log(
    "Staff response:",
    messageId
  );
  console.log(
    "Responded at:",
    existingCase.respondedAt
  );
  console.log("Status: responded");
  console.log("=======================================");
  console.log("");
}

// ============================================================
// CHECK FOR OVERDUE SLA CASES
// ============================================================

function checkPendingCases() {
  const now = new Date();

  for (const [conversationId, caseData] of pendingCases) {

    if (caseData.status !== "pending") {
      continue;
    }

    const deadline =
      new Date(caseData.deadline);

    if (now >= deadline) {

      caseData.status = "escalation_due";

      caseData.escalationDueAt =
        now.toISOString();

      console.log("");
      console.log("========== ESCALATION DUE ==========");
      console.log(
        "Conversation:",
        conversationId
      );
      console.log(
        "Message ID:",
        caseData.messageId
      );
      console.log(
        "Contact:",
        caseData.contactName || "Unknown"
      );
      console.log(
        "Original message:",
        caseData.content
      );
      console.log(
        "Deadline:",
        caseData.deadline
      );
      console.log(
        "Escalation due:",
        caseData.escalationDueAt
      );
      console.log("====================================");
      console.log("");

      // IMPORTANT:
      // Do not delete this case yet.
      // Later this is where WhatsApp alert
      // will be triggered.
    }
  }
}

// Check SLA cases every 30 seconds.
setInterval(
  checkPendingCases,
  30 * 1000
);

// ============================================================
// CHATWOOT WEBHOOK
// ============================================================

app.post(
  "/webhooks/chatwoot",
  (req, res) => {

    // --------------------------------------------------------
    // SECURITY
    // --------------------------------------------------------

    if (!verifyChatwootSignature(req)) {

      console.error(
        "INVALID CHATWOOT WEBHOOK SIGNATURE"
      );

      return res.status(401).json({
        received: false,
        error: "Invalid webhook signature"
      });
    }

    const payload = req.body || {};

    // --------------------------------------------------------
    // ONLY PROCESS message_created
    // --------------------------------------------------------

    if (
      payload.event &&
      payload.event !== "message_created"
    ) {
      return res.status(200).json({
        received: true,
        ignored: true
      });
    }

    // --------------------------------------------------------
    // EXTRACT CHATWOOT DATA
    // --------------------------------------------------------

    const message =
      payload.message || {};

    const conversation =
      payload.conversation || {};

    const sender =
      payload.sender || {};

    const conversationId =
      conversation.id ||
      message.conversation_id ||
      null;

    const messageId =
      payload.id ||
      message.id ||
      null;

    const messageType =
      payload.message_type ||
      message.message_type ||
      null;

    const content =
      payload.content ||
      message.content ||
      "";

    const createdAt =
      message.created_at ||
      payload.created_at ||
      new Date().toISOString();

    const contactName =
      sender.name ||
      sender.email ||
      sender.phone_number ||
      sender.id ||
      "Unknown";

    const attachments =
      message.attachments ||
      payload.attachments ||
      [];

    // --------------------------------------------------------
    // BASIC LOG
    // --------------------------------------------------------

    console.log("");
    console.log("========== CHATWOOT MESSAGE ==========");
    console.log("Event:", payload.event);
    console.log("Message ID:", messageId);
    console.log("Message Type:", messageType);
    console.log(
      "Conversation ID:",
      conversationId
    );
    console.log("Contact:", contactName);
    console.log("Content:", content);
    console.log(
      "Attachments:",
      attachments.length
    );
    console.log("======================================");

    // --------------------------------------------------------
    // VALIDATION
    // --------------------------------------------------------

    if (!conversationId || !messageId) {

      console.log(
        "Missing conversation ID or message ID."
      );

      return res.status(200).json({
        received: true,
        ignored: true,
        reason: "Missing conversation/message ID"
      });
    }

    // --------------------------------------------------------
    // CLIENT MESSAGE
    // Chatwoot message_type = incoming
    // --------------------------------------------------------

    if (messageType === "incoming") {

      createPendingCase({
        conversationId,
        messageId,
        content,
        createdAt,
        contactName,
        attachments
      });

      return res.status(200).json({
        received: true,
        processed: true,
        type: "incoming",
        sla: "started"
      });
    }

    // --------------------------------------------------------
    // STAFF MESSAGE
    // Chatwoot message_type = outgoing
    // --------------------------------------------------------

    if (messageType === "outgoing") {

      resolvePendingCase(
        conversationId,
        messageId
      );

      return res.status(200).json({
        received: true,
        processed: true,
        type: "outgoing",
        sla: "resolved"
      });
    }

    // --------------------------------------------------------
    // UNKNOWN MESSAGE TYPE
    // --------------------------------------------------------

    console.log(
      "Unknown message type:",
      messageType
    );

    return res.status(200).json({
      received: true,
      processed: false,
      reason: "Unknown message type"
    });
  }
);

// ============================================================
// START SERVER
// ============================================================

app.listen(
  PORT,
  "0.0.0.0",
  () => {
    console.log(
      `Chatwoot escalation service running on port ${PORT}`
    );

    console.log(
      `Working hours: ${WORK_START_HOUR}:00 - ${WORK_END_HOUR}:00`
    );

    console.log(
      `SLA: ${SLA_WORKING_HOURS} working hours`
    );
  }
);
