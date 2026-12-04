import express from "express";
import crypto from "crypto";

const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================
// CONFIG
// ============================================================

const CHATWOOT_WEBHOOK_SECRET = process.env.CHATWOOT_WEBHOOK_SECRET;

const RAPIDROUTER_URL =
  "https://rapidrouter.ai/api/v1/chat/completions";

const RAPIDROUTER_API_KEY = process.env.RAPIDROUTER_API_KEY;

const AI_MODEL = "deepseek/deepseek-v4-flash";

// Chatwoot API
const CHATWOOT_BASE_URL =
  process.env.CHATWOOT_BASE_URL || "https://meet.dndokania.com";

const CHATWOOT_API_TOKEN =
  process.env.CHATWOOT_API_TOKEN;

const CHATWOOT_ACCOUNT_ID =
  process.env.CHATWOOT_ACCOUNT_ID || "1";

const CHATWOOT_ALERT_CONVERSATION_ID =
  process.env.CHATWOOT_ALERT_CONVERSATION_ID || "2";

// Working hours
const WORK_START_HOUR = 11; // 11:00 AM
const WORK_END_HOUR = 19;   // 7:00 PM

// SLA
const SLA_WORKING_HOURS = 4;

// In-memory pending cases for pilot
const pendingCases = new Map();

// ============================================================
// RAW BODY CAPTURE
// ============================================================

app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf.toString("utf8");
    },
  })
);

// ============================================================
// BASIC ROUTES
// ============================================================

app.get("/", (req, res) => {
  res.json({
    service: "Chatwoot AI Escalation",
    status: "running",
    ai_model: AI_MODEL,
    sla_working_hours: SLA_WORKING_HOURS,
    working_hours: "11:00-19:00",
    chatwoot_alert_conversation: CHATWOOT_ALERT_CONVERSATION_ID,
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "healthy",
  });
});

// ============================================================
// CHATWOOT WEBHOOK SIGNATURE VERIFICATION
// ============================================================

function verifyChatwootWebhook(req) {
  if (!CHATWOOT_WEBHOOK_SECRET) {
    console.error("CHATWOOT_WEBHOOK_SECRET is missing");
    return false;
  }

  const timestamp = req.headers["x-chatwoot-timestamp"];
const signature = req.headers["x-chatwoot-signature"];
const timestamp = req.headers["x-chatwoot-timestamp"];
const secret = process.env.CHATWOOT_WEBHOOK_SECRET;

console.log(
  `[WEBHOOK DEBUG] timestamp present: ${!!timestamp} | signature present: ${!!signature} | secret present: ${!!secret}`
);

if (!timestamp || !signature || !secret) {
  console.error("[WEBHOOK] Missing signature authentication data");

  return res.status(401).json({
    error: "Missing webhook authentication data",
  });
}

console.log(
  `[WEBHOOK DEBUG] timestamp=${timestamp} | signature length=${signature.length}`
);

const signedPayload = `${timestamp}.${req.rawBody}`;

const expectedSignature =
  "sha256=" +
  crypto
    .createHmac("sha256", secret)
    .update(signedPayload)
    .digest("hex");

const receivedBuffer = Buffer.from(signature);
const expectedBuffer = Buffer.from(expectedSignature);

const validSignature =
  receivedBuffer.length === expectedBuffer.length &&
  crypto.timingSafeEqual(receivedBuffer, expectedBuffer);

console.log(
  `[WEBHOOK DEBUG] signature valid: ${validSignature}`
);

if (!validSignature) {
  console.error("[WEBHOOK] Invalid Chatwoot signature");

  return res.status(401).json({
    error: "Invalid Chatwoot signature",
  });
}
  if (!timestamp || !signature) {
    console.error("Missing Chatwoot webhook headers");
    return false;
  }

  const timestampNumber = Number(timestamp);

  if (!Number.isFinite(timestampNumber)) {
    console.error("Invalid Chatwoot timestamp");
    return false;
  }

  // Reject requests older/newer than 5 minutes
  const now = Math.floor(Date.now() / 1000);

  if (Math.abs(now - timestampNumber) > 300) {
    console.error("Chatwoot webhook timestamp outside allowed window");
    return false;
  }

  const rawBody = req.rawBody || "";

  const payload = `${timestamp}.${rawBody}`;

  const expectedSignature = crypto
    .createHmac("sha256", CHATWOOT_WEBHOOK_SECRET)
    .update(payload)
    .digest("hex");

  try {
    return crypto.timingSafeEqual(
      Buffer.from(signature),
      Buffer.from(expectedSignature)
    );
  } catch {
    return false;
  }
}

// ============================================================
// WORKING HOURS
// ============================================================

function isWorkingTime(date) {
  const hour = date.getHours();

  return hour >= WORK_START_HOUR && hour < WORK_END_HOUR;
}

// Move a date to the next working period
function moveToNextWorkingPeriod(date) {
  const result = new Date(date);

  const hour = result.getHours();

  // Before working hours
  if (hour < WORK_START_HOUR) {
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  // At or after working hours
  if (hour >= WORK_END_HOUR) {
    result.setDate(result.getDate() + 1);
    result.setHours(WORK_START_HOUR, 0, 0, 0);
    return result;
  }

  return result;
}

// ============================================================
// SLA CALCULATOR
// ============================================================

function calculateWorkingDeadline(startDate, workingHours) {
  let current = new Date(startDate);
  let remainingMs = workingHours * 60 * 60 * 1000;

  current = moveToNextWorkingPeriod(current);

  while (remainingMs > 0) {
    const endOfWorkingDay = new Date(current);

    endOfWorkingDay.setHours(WORK_END_HOUR, 0, 0, 0);

    const availableToday =
      endOfWorkingDay.getTime() - current.getTime();

    if (remainingMs <= availableToday) {
      return new Date(current.getTime() + remainingMs);
    }

    remainingMs -= availableToday;

    current = new Date(current);
    current.setDate(current.getDate() + 1);
    current.setHours(WORK_START_HOUR, 0, 0, 0);
  }

  return current;
}

// ============================================================
// AI CLASSIFICATION
// ============================================================

async function classifyMessage(message) {
  if (!RAPIDROUTER_API_KEY) {
    throw new Error("RAPIDROUTER_API_KEY is missing");
  }

  const systemPrompt = `
You classify client WhatsApp messages for a Chartered Accountant's office.

Return ONLY valid JSON.

Priority definitions:

CRITICAL:
- Serious, urgent, deadline-sensitive, legally significant,
  financially significant, potentially damaging, or requiring
  prompt attention.
- Examples include tax notices, GST notices, legal notices,
  urgent statutory deadlines, major payment/blocking issues,
  serious compliance issues, or explicit urgent requests
  involving a serious matter.

IMPORTANT:
- Meaningful staff action is required, but the matter is not
  clearly critical or immediately dangerous.
- Examples include documents requiring checking, important
  compliance questions, follow-ups, approvals, or substantive
  client requests.

NORMAL:
- Routine, informational, administrative, conversational,
  or low-priority messages.
- Simple status questions or ordinary document requests.

IMPORTANT:
Do NOT classify something as CRITICAL merely because it mentions:
- Income Tax department
- GST department
- government
- notice
- email
- document

Judge the actual seriousness and urgency.

Return exactly:

{
  "priority": "CRITICAL|IMPORTANT|NORMAL",
  "requires_action": true,
  "category": "short category",
  "confidence": 0.0,
  "reason": "short explanation"
}

confidence must be between 0 and 1.
`;

  const userPrompt = `
Client message:

${message || "(no text content)"}
`;

  const response = await fetch(RAPIDROUTER_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${RAPIDROUTER_API_KEY}`,
    },
    body: JSON.stringify({
      model: AI_MODEL,
      temperature: 0,
      messages: [
        {
          role: "system",
          content: systemPrompt,
        },
        {
          role: "user",
          content: userPrompt,
        },
      ],
    }),
  });

  const responseText = await response.text();

  if (!response.ok) {
    throw new Error(
      `RapidRouter HTTP ${response.status}: ${responseText}`
    );
  }

  let data;

  try {
    data = JSON.parse(responseText);
  } catch {
    throw new Error("RapidRouter returned invalid JSON response");
  }

  const content =
    data?.choices?.[0]?.message?.content;

  if (!content) {
    throw new Error("RapidRouter response missing message content");
  }

  let cleaned = content.trim();

  // Remove markdown code fences if model adds them
  cleaned = cleaned
    .replace(/^```json\s*/i, "")
    .replace(/^```\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  let result;

  try {
    result = JSON.parse(cleaned);
  } catch {
    throw new Error(
      `AI returned non-JSON classification: ${content}`
    );
  }

  const allowedPriorities = [
    "CRITICAL",
    "IMPORTANT",
    "NORMAL",
  ];

  if (!allowedPriorities.includes(result.priority)) {
    throw new Error(
      `Invalid AI priority: ${result.priority}`
    );
  }

  result.requires_action =
    Boolean(result.requires_action);

  result.confidence =
    Number(result.confidence);

  return result;
}

// ============================================================
// CHATWOOT ALERT
// ============================================================

async function sendChatwootAlert(caseData) {
  if (!CHATWOOT_API_TOKEN) {
    throw new Error("CHATWOOT_API_TOKEN is missing");
  }

  const url =
    `${CHATWOOT_BASE_URL}/api/v1/accounts/` +
    `${CHATWOOT_ACCOUNT_ID}/conversations/` +
    `${CHATWOOT_ALERT_CONVERSATION_ID}/messages`;

  const message = `
🚨 CLIENT MESSAGE ESCALATION

Priority: ${caseData.priority}

Category: ${caseData.category}

AI Confidence: ${caseData.confidence}

Client Message:
${caseData.content || "(no text content)"}

Conversation ID: ${caseData.conversationId}

Message ID: ${caseData.messageId}

Received:
${new Date(caseData.createdAt).toLocaleString("en-IN")}

⏰ SLA exceeded:
4 working hours

Please check the client conversation in Chatwoot.
`;

  console.log(
    `[CHATWOOT] Sending escalation for message ${caseData.messageId}`
  );

  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",

      // Chatwoot current Bearer authentication
      Authorization: `Bearer ${CHATWOOT_API_TOKEN}`,
    },
    body: JSON.stringify({
      content: message.trim(),
      message_type: "outgoing",
      private: false,
      content_type: "text",
    }),
  });

  const responseText = await response.text();

  if (!response.ok) {
    throw new Error(
      `Chatwoot API HTTP ${response.status}: ${responseText}`
    );
  }

  let result;

  try {
    result = JSON.parse(responseText);
  } catch {
    result = responseText;
  }

  console.log(
    `[CHATWOOT] Escalation sent successfully for message ${caseData.messageId}`
  );

  return result;
}

// ============================================================
// CREATE SLA CASE
// ============================================================

function createPendingCase({
  messageId,
  conversationId,
  content,
  createdAt,
  priority,
  category,
  confidence,
  attachments,
}) {
  const startTime = new Date(createdAt || Date.now());

  const deadline = calculateWorkingDeadline(
    startTime,
    SLA_WORKING_HOURS
  );

  const caseData = {
    messageId,
    conversationId,
    content,
    createdAt: startTime.toISOString(),

    priority,
    category,
    confidence,

    attachments: attachments || [],

    deadline: deadline.toISOString(),

    status: "pending",

    escalationSent: false,
    escalationSentAt: null,
  };

  pendingCases.set(String(conversationId), caseData);

  console.log(
    `[SLA] Pending case created | ` +
    `conversation=${conversationId} | ` +
    `message=${messageId} | ` +
    `priority=${priority} | ` +
    `deadline=${deadline.toISOString()}`
  );

  return caseData;
}

// ============================================================
// RESOLVE SLA CASE
// ============================================================

function resolvePendingCase(conversationId, messageId) {
  const key = String(conversationId);

  const existingCase = pendingCases.get(key);

  if (!existingCase) {
    console.log(
      `[SLA] No pending case found for conversation ${conversationId}`
    );

    return;
  }

  existingCase.status = "responded";
  existingCase.respondedAt = new Date().toISOString();
  existingCase.responseMessageId = messageId;

  console.log(
    `[SLA] Case resolved | ` +
    `conversation=${conversationId} | ` +
    `originalMessage=${existingCase.messageId} | ` +
    `response=${messageId}`
  );

  pendingCases.delete(key);
}

// ============================================================
// CHECK PENDING CASES
// ============================================================

async function checkPendingCases() {
  const now = new Date();

  for (const [conversationId, caseData] of pendingCases.entries()) {
    if (caseData.status !== "pending") {
      continue;
    }

    if (caseData.escalationSent) {
      continue;
    }

    const deadline = new Date(caseData.deadline);

    if (now >= deadline) {
      console.log(
        `[SLA] SLA EXCEEDED | ` +
        `conversation=${conversationId} | ` +
        `message=${caseData.messageId}`
      );

      try {
        await sendChatwootAlert(caseData);

        caseData.escalationSent = true;
        caseData.escalationSentAt = new Date().toISOString();
        caseData.status = "escalated";

        console.log(
          `[SLA] Escalation completed | ` +
          `conversation=${conversationId}`
        );

        // Keep the case in memory so we don't send duplicates.
        pendingCases.set(conversationId, caseData);
      } catch (error) {
        console.error(
          `[CHATWOOT] Failed to send escalation:`,
          error.message
        );

        // Keep case pending.
        // The next 30-second check will retry.
      }
    }
  }
}

// ============================================================
// CHATWOOT WEBHOOK
// ============================================================

app.post("/webhooks/chatwoot", async (req, res) => {
  if (!verifyChatwootWebhook(req)) {
    console.error("[WEBHOOK] Invalid Chatwoot signature");

    return res.status(401).json({
      error: "Invalid signature",
    });
  }

  // Respond immediately to Chatwoot.
  res.status(200).json({
    received: true,
  });

  try {
    const payload = req.body;

    console.log(
      `[WEBHOOK] Event received: ${payload?.event}`
    );

    if (payload?.event !== "message_created") {
      return;
    }

    const messageType = payload?.message_type;

    const messageId =
      payload?.id ||
      payload?.message?.id;

    const conversationId =
      payload?.conversation?.id ||
      payload?.conversation_id;

    const content =
      payload?.content ||
      payload?.message?.content ||
      "";

    const createdAt =
      payload?.created_at ||
      new Date().toISOString();

    const attachments =
      payload?.attachments ||
      payload?.message?.attachments ||
      [];

    console.log(
      `[WEBHOOK] message=${messageId} | ` +
      `type=${messageType} | ` +
      `conversation=${conversationId}`
    );

    // --------------------------------------------------------
    // STAFF RESPONSE
    // --------------------------------------------------------

    if (messageType === "outgoing") {
      resolvePendingCase(
        conversationId,
        messageId
      );

      return;
    }

    // --------------------------------------------------------
    // CLIENT MESSAGE
    // --------------------------------------------------------

    if (messageType !== "incoming") {
      console.log(
        `[WEBHOOK] Ignoring message type: ${messageType}`
      );

      return;
    }

    // Ignore our own alert conversation.
    //
    // This prevents the alert sent to personal WhatsApp
    // from creating another SLA case.
    if (
      String(conversationId) ===
      String(CHATWOOT_ALERT_CONVERSATION_ID)
    ) {
      console.log(
        `[WEBHOOK] Ignoring alert conversation ${conversationId}`
      );

      return;
    }

    // --------------------------------------------------------
    // AI CLASSIFICATION
    // --------------------------------------------------------

    let classification;

    try {
      classification = await classifyMessage(content);

      console.log(
        `[AI] Classification | ` +
        `priority=${classification.priority} | ` +
        `requires_action=${classification.requires_action} | ` +
        `category=${classification.category} | ` +
        `confidence=${classification.confidence}`
      );

      console.log(
        `[AI] Reason: ${classification.reason}`
      );
    } catch (error) {
      console.error(
        `[AI] Classification failed:`,
        error.message
      );

      // Pilot safety behavior:
      // If AI fails, DO NOT automatically create an SLA case.
      return;
    }

    // --------------------------------------------------------
    // NORMAL / NO ACTION
    // --------------------------------------------------------

    if (
      classification.priority === "NORMAL" ||
      classification.requires_action !== true
    ) {
      console.log(
        `[SLA] No SLA created for message ${messageId}`
      );

      return;
    }

    // --------------------------------------------------------
    // CRITICAL / IMPORTANT
    // --------------------------------------------------------

    createPendingCase({
      messageId,
      conversationId,
      content,
      createdAt,

      priority: classification.priority,
      category: classification.category,
      confidence: classification.confidence,

      attachments,
    });
  } catch (error) {
    console.error(
      "[WEBHOOK] Processing error:",
      error
    );
  }
});

// ============================================================
// SLA CHECKER
// ============================================================

setInterval(() => {
  checkPendingCases().catch((error) => {
    console.error(
      "[SLA] Checker error:",
      error
    );
  });
}, 30 * 1000);

// ============================================================
// START SERVER
// ============================================================

app.listen(PORT, () => {
  console.log(
    `Chatwoot AI Escalation service listening on port ${PORT}`
  );

  console.log(
    `AI model: ${AI_MODEL}`
  );

  console.log(
    `Working hours: ${WORK_START_HOUR}:00-${WORK_END_HOUR}:00`
  );

  console.log(
    `SLA: ${SLA_WORKING_HOURS} working hours`
  );

  console.log(
    `Chatwoot: ${CHATWOOT_BASE_URL}`
  );

  console.log(
    `Alert account: ${CHATWOOT_ACCOUNT_ID}`
  );

  console.log(
    `Alert conversation: ${CHATWOOT_ALERT_CONVERSATION_ID}`
  );
});
