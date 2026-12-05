import express from "express";
import crypto from "crypto";

// ============================================================
// TIMEZONE
// ============================================================

// Force all Date-based working-hour calculations to IST.
process.env.TZ = "Asia/Kolkata";

const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================
// CONFIG
// ============================================================

const CHATWOOT_WEBHOOK_SECRET =
  process.env.CHATWOOT_WEBHOOK_SECRET;

const RAPIDROUTER_URL =
  "https://rapidrouter.ai/api/v1/chat/completions";

const RAPIDROUTER_API_KEY =
  process.env.RAPIDROUTER_API_KEY;

const AI_MODEL =
  "deepseek/deepseek-v4-flash";

// ============================================================
// CHATWOOT API
// ============================================================

const CHATWOOT_BASE_URL =
  process.env.CHATWOOT_BASE_URL ||
  "https://meet.dndokania.com";

const CHATWOOT_API_TOKEN =
  process.env.CHATWOOT_API_TOKEN;

const CHATWOOT_ACCOUNT_ID =
  process.env.CHATWOOT_ACCOUNT_ID || "1";

const CHATWOOT_ALERT_CONVERSATION_ID =
  process.env.CHATWOOT_ALERT_CONVERSATION_ID || "2";

// ============================================================
// WORKING HOURS
// ============================================================

const WORK_START_HOUR = 11; // 11:00 AM IST
const WORK_END_HOUR = 19;   // 7:00 PM IST

// ============================================================
// SLA
// ============================================================

// DAILY BATCH MODE
// Unanswered client messages are reviewed by AI at the daily cutoff.
// Default cutoff: 5:00 PM IST.
const ESCALATION_MODE =
  (process.env.ESCALATION_MODE || "DAILY").toUpperCase();

const DAILY_ESCALATION_HOUR = Number(
  process.env.DAILY_ESCALATION_HOUR || 17
);

const DAILY_ESCALATION_MINUTE = Number(
  process.env.DAILY_ESCALATION_MINUTE || 0
);

// ============================================================
// IN-MEMORY PENDING CASES
// ============================================================

// Pilot only.
// Cases will be lost if the application restarts/redeploys.
const pendingMessages = new Map();

// ============================================================
// RAW BODY CAPTURE
// ============================================================

// IMPORTANT:
// Chatwoot signature verification requires the exact raw body.
// Do not remove this.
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
    escalation_mode: ESCALATION_MODE,
    daily_escalation_time: `${String(DAILY_ESCALATION_HOUR).padStart(2, "0")}:${String(DAILY_ESCALATION_MINUTE).padStart(2, "0")} IST`,
    chatwoot_alert_conversation:
      CHATWOOT_ALERT_CONVERSATION_ID,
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
    console.error(
      "[WEBHOOK] CHATWOOT_WEBHOOK_SECRET is missing"
    );

    return false;
  }

  const timestamp =
    req.headers["x-chatwoot-timestamp"];

  const signature =
    req.headers["x-chatwoot-signature"];

  // ----------------------------------------------------------
  // TEMPORARY DEBUG
  // ----------------------------------------------------------

  console.log(
    `[WEBHOOK DEBUG] timestamp present: ${!!timestamp} | ` +
    `signature present: ${!!signature} | ` +
    `secret present: ${!!CHATWOOT_WEBHOOK_SECRET}`
  );

  if (!timestamp || !signature) {
    console.error(
      "[WEBHOOK] Missing Chatwoot signature headers"
    );

    return false;
  }

  console.log(
    `[WEBHOOK DEBUG] timestamp=${timestamp} | ` +
    `signature length=${signature.length}`
  );

  // ----------------------------------------------------------
  // TIMESTAMP VALIDATION
  // ----------------------------------------------------------

  const timestampNumber = Number(timestamp);

  if (!Number.isFinite(timestampNumber)) {
    console.error(
      "[WEBHOOK] Invalid Chatwoot timestamp"
    );

    return false;
  }

  // Reject requests older/newer than 5 minutes.
  const now = Math.floor(Date.now() / 1000);

  if (
    Math.abs(now - timestampNumber) > 300
  ) {
    console.error(
      "[WEBHOOK] Chatwoot webhook timestamp outside allowed window"
    );

    return false;
  }

  // ----------------------------------------------------------
  // RAW BODY
  // ----------------------------------------------------------

  const rawBody = req.rawBody || "";

  // Chatwoot signs:
  //
  // timestamp + "." + raw_body
  //
  const signedPayload =
    `${timestamp}.${rawBody}`;

  // ----------------------------------------------------------
  // HMAC-SHA256
  // ----------------------------------------------------------

  const expectedSignature =
    "sha256=" +
    crypto
      .createHmac(
        "sha256",
        CHATWOOT_WEBHOOK_SECRET
      )
      .update(signedPayload)
      .digest("hex");

  // ----------------------------------------------------------
  // CONSTANT-TIME COMPARISON
  // ----------------------------------------------------------

  const receivedBuffer =
    Buffer.from(signature);

  const expectedBuffer =
    Buffer.from(expectedSignature);

  const validSignature =
    receivedBuffer.length ===
      expectedBuffer.length &&
    crypto.timingSafeEqual(
      receivedBuffer,
      expectedBuffer
    );

  console.log(
    `[WEBHOOK DEBUG] signature valid: ${validSignature}`
  );

  if (!validSignature) {
    console.error(
      "[WEBHOOK] Invalid Chatwoot signature"
    );

    return false;
  }

  return true;
}

// ============================================================
// MESSAGE TYPE NORMALIZATION
// ============================================================

// Chatwoot commonly uses:
// 0 = incoming
// 1 = outgoing
//
// Depending on payload/version, values can also appear
// as strings.

function normalizeMessageType(messageType) {
  if (
    messageType === 0 ||
    messageType === "0" ||
    messageType === "incoming"
  ) {
    return "incoming";
  }

  if (
    messageType === 1 ||
    messageType === "1" ||
    messageType === "outgoing"
  ) {
    return "outgoing";
  }

  return String(messageType || "");
}

// ============================================================
// DATE NORMALIZATION
// ============================================================

function normalizeCreatedAt(value) {
  if (!value) {
    return new Date();
  }

  // Unix timestamp in seconds.
  if (
    typeof value === "number" &&
    value < 100000000000
  ) {
    return new Date(value * 1000);
  }

  // Numeric string containing Unix timestamp.
  if (
    typeof value === "string" &&
    /^\d+$/.test(value)
  ) {
    const numericValue = Number(value);

    if (
      Number.isFinite(numericValue) &&
      numericValue < 100000000000
    ) {
      return new Date(numericValue * 1000);
    }
  }

  const parsed = new Date(value);

  if (Number.isNaN(parsed.getTime())) {
    return new Date();
  }

  return parsed;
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

// ============================================================
// MOVE TO NEXT WORKING PERIOD
// ============================================================

function moveToNextWorkingPeriod(date) {
  const result = new Date(date);

  const hour = result.getHours();

  // Before working hours.
  if (hour < WORK_START_HOUR) {
    result.setHours(
      WORK_START_HOUR,
      0,
      0,
      0
    );

    return result;
  }

  // At or after working hours.
  if (hour >= WORK_END_HOUR) {
    result.setDate(
      result.getDate() + 1
    );

    result.setHours(
      WORK_START_HOUR,
      0,
      0,
      0
    );

    return result;
  }

  return result;
}

// ============================================================
// SLA CALCULATOR
// ============================================================

// Production working-hour calculator.
// Currently not used during 2-minute TEST MODE.
//
// It will be used again when production SLA is restored.

function calculateWorkingDeadline(
  startDate,
  workingHours
) {
  let current = new Date(startDate);

  let remainingMs =
    workingHours *
    60 *
    60 *
    1000;

  current =
    moveToNextWorkingPeriod(current);

  while (remainingMs > 0) {
    const endOfWorkingDay =
      new Date(current);

    endOfWorkingDay.setHours(
      WORK_END_HOUR,
      0,
      0,
      0
    );

    const availableToday =
      endOfWorkingDay.getTime() -
      current.getTime();

    if (
      remainingMs <= availableToday
    ) {
      return new Date(
        current.getTime() +
        remainingMs
      );
    }

    remainingMs -= availableToday;

    current = new Date(current);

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
// AI CLASSIFICATION
// ============================================================

async function classifyMessage(message) {
  if (!RAPIDROUTER_API_KEY) {
    throw new Error(
      "RAPIDROUTER_API_KEY is missing"
    );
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

  const response = await fetch(
    RAPIDROUTER_URL,
    {
      method: "POST",

      headers: {
        "Content-Type": "application/json",
        Authorization:
          `Bearer ${RAPIDROUTER_API_KEY}`,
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
    }
  );

  const responseText =
    await response.text();

  if (!response.ok) {
    throw new Error(
      `RapidRouter HTTP ${response.status}: ${responseText}`
    );
  }

  let data;

  try {
    data = JSON.parse(responseText);
  } catch {
    throw new Error(
      "RapidRouter returned invalid JSON response"
    );
  }

  const content =
    data?.choices?.[0]?.message?.content;

  if (!content) {
    throw new Error(
      "RapidRouter response missing message content"
    );
  }

  let cleaned =
    content.trim();

  // Remove markdown code fences if model adds them.
  cleaned = cleaned
    .replace(
      /^```json\s*/i,
      ""
    )
    .replace(
      /^```\s*/i,
      ""
    )
    .replace(
      /\s*```$/i,
      ""
    )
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

  if (
    !allowedPriorities.includes(
      result.priority
    )
  ) {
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

async function sendChatwootAlert(
  caseData
) {
  if (!CHATWOOT_API_TOKEN) {
    throw new Error(
      "CHATWOOT_API_TOKEN is missing"
    );
  }

  const url =
    `${CHATWOOT_BASE_URL}/api/v1/accounts/` +
    `${CHATWOOT_ACCOUNT_ID}/conversations/` +
    `${CHATWOOT_ALERT_CONVERSATION_ID}/messages`;

  const message = `
🚨 CLIENT MESSAGE ESCALATION — DAILY

Client:
${caseData.contactName || "Unknown"}

Contact:
${caseData.contactPhone || "Unknown"}

Priority: ${caseData.priority}

Category: ${caseData.category}

AI Confidence: ${caseData.confidence}

Client Message:
${caseData.content || "(no text content)"}

Conversation ID: ${caseData.conversationId}

Message ID: ${caseData.messageId}

Received:
${new Date(
  caseData.createdAt
).toLocaleString("en-IN", {
  timeZone: "Asia/Kolkata",
})}

⏰ Daily escalation cutoff:
5:00 PM IST

Pending for:
${formatPendingDuration(caseData.createdAt)}

Please check the client conversation in Meet.
`;

  console.log(
    `[CHATWOOT] Sending escalation for message ${caseData.messageId}`
  );

  const response =
    await fetch(url, {
      method: "POST",

      headers: {
        "Content-Type": "application/json",

        // Chatwoot API authentication.
        Authorization:
          `Bearer ${CHATWOOT_API_TOKEN}`,
      },

      body: JSON.stringify({
        content: message.trim(),
        message_type: "outgoing",
        private: false,
        content_type: "text",
      }),
    });

  const responseText =
    await response.text();

  if (!response.ok) {
    throw new Error(
      `Chatwoot API HTTP ${response.status}: ${responseText}`
    );
  }

  let result;

  try {
    result =
      JSON.parse(responseText);
  } catch {
    result =
      responseText;
  }

  console.log(
    `[CHATWOOT] Escalation sent successfully for message ${caseData.messageId}`
  );

  return result;
}

// ============================================================
// DAILY ESCALATION HELPERS
// ============================================================

function calculateDailyEscalationDeadline(startDate) {
  const result = new Date(startDate);

  const cutoffToday = new Date(result);
  cutoffToday.setHours(
    DAILY_ESCALATION_HOUR,
    DAILY_ESCALATION_MINUTE,
    0,
    0
  );

  // Message before 5:00 PM belongs to today's 5:00 PM batch.
  if (result < cutoffToday) {
    return cutoffToday;
  }

  // Message at/after 5:00 PM belongs to tomorrow's batch.
  const cutoffTomorrow = new Date(cutoffToday);
  cutoffTomorrow.setDate(cutoffTomorrow.getDate() + 1);

  return cutoffTomorrow;
}

function formatPendingDuration(createdAt) {
  const start = new Date(createdAt);
  const now = new Date();
  let seconds = Math.max(0, Math.floor((now.getTime() - start.getTime()) / 1000));

  const hours = Math.floor(seconds / 3600);
  seconds %= 3600;
  const minutes = Math.floor(seconds / 60);

  if (hours > 0) {
    return `${hours} hours ${minutes} minutes`;
  }

  return `${minutes} minutes`;
}

// ============================================================
// CONVERSATION CLOSING / GREETING FILTER
// ============================================================

function isConversationClosingMessage(content) {
  if (!content) return false;

  const normalized = content
    .toLowerCase()
    .trim()
    .replace(/[.!?,]+$/g, "")
    .replace(/\s+/g, " ");

  const closingMessages = [
    "hi", "hii", "hiii", "hello", "hey",
    "hi sir", "hii sir", "hiii sir", "hello sir", "hey sir",
    "thanks", "thank you", "thankyou", "thanks sir", "thank you sir", "thankyou sir",
    "ok", "okay", "ok sir", "okay sir",
    "thik hai", "theek hai", "thik h", "theek h", "thik hai sir", "theek hai sir",
    "haan", "han", "haan sir", "han sir", "haan ji", "han ji", "ji", "ji sir",
    "done", "done sir", "got it", "got it sir", "understood", "understood sir",
    "fine", "fine sir", "no problem", "no problem sir",
    "good morning", "good morning sir", "good afternoon", "good afternoon sir",
    "good evening", "good evening sir"
  ];

  if (closingMessages.includes(normalized)) return true;

  const combinedClosingPatterns = [
    /^ok(ay)? sir thank(s| you)$/,
    /^ok(ay)? thank(s| you)$/,
    /^thank(s| you) sir$/,
    /^thik hai thank(s| you)$/,
    /^theek hai thank(s| you)$/,
    /^ok(ay)? sir got it$/,
    /^ok(ay)? got it$/
  ];

  return combinedClosingPatterns.some((pattern) => pattern.test(normalized));
}

// ============================================================
// OTP / VERIFICATION CODE FILTER
// ============================================================
//
// OTP messages are ignored BEFORE any AI call.
//
// Examples ignored:
//   3364764
//   123456
//   AD5463K
//   Your OTP is 3364764
//   OTP: AD5463K
//
// We deliberately require the message to be only an OTP/code
// or a short OTP notification. A normal substantive message
// containing a number/code is NOT automatically ignored.

function isOtpMessage(content) {
  if (!content) return false;

  const normalized = content
    .toLowerCase()
    .trim()
    .replace(/\s+/g, " ");

  if (!normalized) return false;

  // Pure numeric OTP / verification code: 4-8 digits.
  if (/^\d{4,8}$/.test(normalized)) {
    return true;
  }

  // Pure alphanumeric OTP, e.g. AD5463K.
  // Require both letters and digits to avoid filtering normal words.
  if (
    /^[a-z0-9]{5,12}$/.test(normalized) &&
    /[a-z]/.test(normalized) &&
    /\d/.test(normalized)
  ) {
    return true;
  }

  // OTP notification containing a clear OTP keyword.
  const hasOtpKeyword =
    /\b(otp|one[- ]time password|verification code|verify code|security code|authentication code)\b/i.test(
      normalized
    );

  if (!hasOtpKeyword) {
    return false;
  }

  // Numeric or alphanumeric code appearing in a short OTP message.
  const hasCode =
    /\b\d{4,8}\b/.test(normalized) ||
    /\b[a-z0-9]{5,12}\b/i.test(normalized);

  return hasCode;
}

// ============================================================
// STORE UNANSWERED CLIENT MESSAGE
// ============================================================
//
// IMPORTANT:
// NO AI CALL happens here.
//
// Every substantive incoming client message is stored.
// DeepSeek is called only at the 5:00 PM daily cutoff
// for messages that are still unanswered.

function createPendingMessage({
  messageId,
  conversationId,
  content,
  createdAt,
  attachments,
  contactName,
  contactPhone,
}) {
  const startTime = normalizeCreatedAt(createdAt);
  const deadline = calculateDailyEscalationDeadline(startTime);

  const messageData = {
    messageId,
    conversationId,
    content,
    createdAt: startTime.toISOString(),

    attachments: attachments || [],

    contactName: contactName || "Unknown",
    contactPhone: contactPhone || "Unknown",

    deadline: deadline.toISOString(),

    status: "pending",
    classificationAttempted: false,
    escalationSent: false,
    escalationSentAt: null,
  };

  pendingMessages.set(String(messageId), messageData);

  console.log(
    `[PENDING] Stored unanswered client message | ` +
    `message=${messageId} | ` +
    `conversation=${conversationId} | ` +
    `client="${messageData.contactName}" | ` +
    `phone="${messageData.contactPhone}" | ` +
    `deadline=${deadline.toISOString()}`
  );

  return messageData;
}

// ============================================================
// RESOLVE PENDING CLIENT MESSAGES
// ============================================================
//
// A staff outgoing message resolves all earlier pending client
// messages in the same conversation.
//
// This is intentionally based on MESSAGE ID + timestamp,
// not one case per conversation, so multiple client messages
// can remain tracked independently.

function resolvePendingMessages(
  conversationId,
  outgoingMessageId,
  outgoingCreatedAt
) {
  const responseTime = normalizeCreatedAt(outgoingCreatedAt);
  let resolvedCount = 0;

  for (const [messageId, pendingMessage] of pendingMessages.entries()) {
    if (
      String(pendingMessage.conversationId) !==
      String(conversationId)
    ) {
      continue;
    }

    if (pendingMessage.status !== "pending") {
      continue;
    }

    const clientMessageTime =
      normalizeCreatedAt(pendingMessage.createdAt);

    // Only resolve messages that existed before the staff response.
    if (clientMessageTime.getTime() > responseTime.getTime()) {
      continue;
    }

    pendingMessage.status = "responded";
    pendingMessage.respondedAt = responseTime.toISOString();
    pendingMessage.responseMessageId = outgoingMessageId;

    resolvedCount += 1;

    pendingMessages.delete(messageId);

    console.log(
      `[PENDING] Message resolved by staff response | ` +
      `clientMessage=${messageId} | ` +
      `conversation=${conversationId} | ` +
      `staffMessage=${outgoingMessageId}`
    );
  }

  if (resolvedCount === 0) {
    console.log(
      `[PENDING] No unresolved client messages to resolve | ` +
      `conversation=${conversationId}`
    );
  } else {
    console.log(
      `[PENDING] Resolved ${resolvedCount} message(s) | ` +
      `conversation=${conversationId}`
    );
  }
}

// ============================================================
// CLASSIFY + ESCALATE ONLY AT DAILY CUTOFF
// ============================================================

async function checkPendingMessages() {
  const now = new Date();

  for (const [messageId, messageData] of pendingMessages.entries()) {
    if (messageData.status !== "pending") {
      continue;
    }

    if (messageData.escalationSent) {
      continue;
    }

    const deadline = new Date(messageData.deadline);

    if (now < deadline) {
      continue;
    }

    console.log(
      `[DAILY 5PM] Unanswered message due for AI review | ` +
      `message=${messageId} | ` +
      `conversation=${messageData.conversationId} | ` +
      `received=${messageData.createdAt}`
    );

    // ----------------------------------------------------------
    // AI CLASSIFICATION HAPPENS HERE — NOT AT MESSAGE RECEIPT
    // ----------------------------------------------------------

    let classification;

    try {
      console.log(
        `[AI] Classifying at daily cutoff | ` +
        `message=${messageId} | ` +
        `content="${messageData.content || "(no text content)"}"`
      );

      classification =
        await classifyMessage(messageData.content);

      messageData.classificationAttempted = true;
      messageData.priority = classification.priority;
      messageData.category = classification.category;
      messageData.confidence = classification.confidence;
      messageData.reason = classification.reason;

      console.log(
        `[AI] Daily classification | ` +
        `message=${messageId} | ` +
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
        `[AI] Daily classification failed for message ${messageId}:`,
        error.message
      );

      // Keep the message pending so the next checker run retries.
      continue;
    }

    // ----------------------------------------------------------
    // NORMAL / NO ACTION
    // ----------------------------------------------------------

    if (
      classification.priority === "NORMAL" ||
      classification.requires_action !== true
    ) {
      messageData.status = "processed";

      console.log(
        `[DAILY 5PM] No escalation | ` +
        `message=${messageId} | ` +
        `priority=${classification.priority}`
      );

      pendingMessages.delete(messageId);
      continue;
    }

    // ----------------------------------------------------------
    // CRITICAL / IMPORTANT -> ESCALATE
    // ----------------------------------------------------------

    try {
      await sendChatwootAlert({
        ...messageData,
        priority: classification.priority,
        category: classification.category,
        confidence: classification.confidence,
      });

      messageData.priority = classification.priority;
      messageData.category = classification.category;
      messageData.confidence = classification.confidence;
      messageData.escalationSent = true;
      messageData.escalationSentAt = new Date().toISOString();
      messageData.status = "escalated";

      console.log(
        `[DAILY 5PM] Escalation completed | ` +
        `message=${messageId} | ` +
        `conversation=${messageData.conversationId} | ` +
        `priority=${classification.priority}`
      );

      // Keep it in memory so the same message is never escalated twice.
      pendingMessages.set(messageId, messageData);
    } catch (error) {
      console.error(
        `[CHATWOOT] Failed to send daily escalation for message ${messageId}:`,
        error.message
      );

      // Keep pending. The next 30-second checker run will retry.
    }
  }
}

// ============================================================
// CHATWOOT WEBHOOK
// ============================================================

app.post(
  "/webhooks/chatwoot",
  async (req, res) => {

    // --------------------------------------------------------
    // SIGNATURE VERIFICATION
    // --------------------------------------------------------

    if (
      !verifyChatwootWebhook(req)
    ) {
      console.error(
        "[WEBHOOK] Invalid Chatwoot signature"
      );

      return res.status(401).json({
        error:
          "Invalid signature",
      });
    }

    // --------------------------------------------------------
    // RESPOND IMMEDIATELY TO CHATWOOT
    // --------------------------------------------------------

    res.status(200).json({
      received: true,
    });

    try {
      const payload =
        req.body;

      console.log(
        `[WEBHOOK] Event received: ${payload?.event}`
      );

      // ------------------------------------------------------
      // ONLY PROCESS MESSAGE_CREATED
      // ------------------------------------------------------

      if (
        payload?.event !==
        "message_created"
      ) {
        return;
      }

      // ------------------------------------------------------
      // MESSAGE TYPE
      // ------------------------------------------------------

      const rawMessageType =
        payload?.message_type ??
        payload?.message?.message_type;

      const messageType =
        normalizeMessageType(
          rawMessageType
        );

      // ------------------------------------------------------
      // MESSAGE ID
      // ------------------------------------------------------

      const messageId =
        payload?.id ||
        payload?.message?.id;

      // ------------------------------------------------------
      // CONVERSATION ID
      // ------------------------------------------------------

      const conversationId =
        payload?.conversation?.id ||
        payload?.message?.conversation?.id ||
        payload?.conversation_id;

// ------------------------------------------------------
// CONTACT DETAILS
// ------------------------------------------------------

const contactName =
  payload?.conversation?.meta?.sender?.name ||
  payload?.sender?.name ||
  "Unknown";

const contactPhone =
  payload?.conversation?.meta?.sender?.phone_number ||
  payload?.sender?.phone_number ||
  "Unknown";
      
      // ------------------------------------------------------
      // MESSAGE CONTENT
      // ------------------------------------------------------

      const content =
        payload?.content ||
        payload?.message?.content ||
        "";

      // ------------------------------------------------------
      // CREATED AT
      // ------------------------------------------------------

      const createdAt =
        payload?.created_at ||
        payload?.message?.created_at ||
        new Date().toISOString();

      // ------------------------------------------------------
      // ATTACHMENTS
      // ------------------------------------------------------

      const attachments =
        payload?.attachments ||
        payload?.message?.attachments ||
        [];

      console.log(
        `[WEBHOOK] message=${messageId} | ` +
        `type=${messageType} | ` +
        `conversation=${conversationId} | ` +
        `content="${content || "(no text content)"}" | ` +
        `attachments=${attachments.length} | ` +
        `client="${contactName}" | ` +
        `phone="${contactPhone}"`
      );

      // --------------------------------------------------------
      // STAFF RESPONSE
      // --------------------------------------------------------

      if (
        messageType ===
        "outgoing"
      ) {
        resolvePendingMessages(
          conversationId,
          messageId,
          createdAt
        );

        return;
      }

      // --------------------------------------------------------
      // ONLY PROCESS INCOMING CLIENT MESSAGES
      // --------------------------------------------------------

      if (
        messageType !==
        "incoming"
      ) {
        console.log(
          `[WEBHOOK] Ignoring message type: ${messageType}`
        );

        return;
      }

      // --------------------------------------------------------
      // IGNORE OUR OWN ALERT CONVERSATION
      // --------------------------------------------------------

      // The escalation is sent to
      // personal WhatsApp through Chatwoot.
      //
      // When that outgoing message generates
      // another webhook, this prevents a loop.

      if (
        String(conversationId) ===
        String(
          CHATWOOT_ALERT_CONVERSATION_ID
        )
      ) {
        console.log(
          `[WEBHOOK] Ignoring alert conversation ${conversationId}`
        );

        return;
      }

      // --------------------------------------------------------
      // GREETING / CLOSING FILTER
      // --------------------------------------------------------

      if (isConversationClosingMessage(content)) {
        console.log(
          `[FILTER] Ignoring greeting/closing message | ` +
          `message=${messageId} | content="${content}"`
        );
        return;
      }

      // --------------------------------------------------------
      // OTP / VERIFICATION CODE FILTER
      // --------------------------------------------------------

      if (isOtpMessage(content)) {
        console.log(
          `[FILTER] Ignoring OTP/verification-code message | ` +
          `message=${messageId} | content="${content}"`
        );
        return;
      }

      // --------------------------------------------------------
      // STORE MESSAGE — DO NOT CALL AI HERE
      // --------------------------------------------------------
      //
      // This is the key change:
      //
      // Incoming client message
      //       ↓
      // Store as pending
      //       ↓
      // Wait until 5:00 PM
      //       ↓
      // If still unanswered -> DeepSeek
      //
      // Therefore Rapid Router is NOT charged for every
      // client message during the day.

      createPendingMessage({
        messageId,
        conversationId,
        content,
        createdAt,
        attachments,
        contactName,
        contactPhone,
      });

      console.log(
        `[PENDING] Waiting for staff response until ` +
        `${formatDailyCutoff()} | message=${messageId}`
      );

    } catch (error) {

      console.error(
        "[WEBHOOK] Processing error:",
        error
      );
    }
  }
);

// ============================================================
// SLA CHECKER
// ============================================================

// Check every 30 seconds.

setInterval(() => {

  checkPendingMessages()
    .catch((error) => {

      console.error(
        "[SLA] Checker error:",
        error
      );

    });

}, 30 * 1000);

// ============================================================
// START SERVER
// ============================================================

app.listen(
  PORT,
  () => {

    console.log(
      `Chatwoot AI Escalation service listening on port ${PORT}`
    );

    console.log(
      `AI model: ${AI_MODEL}`
    );

    console.log(
      `Escalation mode: ${ESCALATION_MODE}`
    );

    console.log(
      `Daily escalation cutoff: ` +
      `${String(DAILY_ESCALATION_HOUR).padStart(2, "0")}:` +
      `${String(DAILY_ESCALATION_MINUTE).padStart(2, "0")} IST`
    );

    console.log(
      `Chatwoot: ${CHATWOOT_BASE_URL}`
    );

    console.log(
      `Alert account: ${CHATWOOT_ACCOUNT_ID}`
    );

    console.log(
      `Alert conversation: ` +
      `${CHATWOOT_ALERT_CONVERSATION_ID}`
    );

  }
);
