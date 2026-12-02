import express from "express";
import crypto from "crypto";

const app = express();
const PORT = process.env.PORT || 3000;

const CHATWOOT_WEBHOOK_SECRET =
  process.env.CHATWOOT_WEBHOOK_SECRET;

const RAPIDROUTER_API_KEY =
  process.env.RAPIDROUTER_API_KEY;

// ============================================================
// CONFIGURATION
// ============================================================

const RAPIDROUTER_URL =
  "https://rapidrouter.ai/api/v1/chat/completions";

const AI_MODEL =
  "deepseek/deepseek-v4-flash";

const WORK_START_HOUR = 11;
const WORK_END_HOUR = 19;
const SLA_WORKING_HOURS = 4;

// Pilot-only in-memory storage.
const pendingCases = new Map();

// ============================================================
// EXPRESS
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
    model: AI_MODEL,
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
    console.error(
      "CHATWOOT_WEBHOOK_SECRET is not configured"
    );
    return false;
  }

  const timestamp =
    req.get("X-Chatwoot-Timestamp");

  const signature =
    req.get("X-Chatwoot-Signature");

  if (!timestamp || !signature || !req.rawBody) {
    return false;
  }

  const timestampSeconds = Number(timestamp);

  if (!Number.isFinite(timestampSeconds)) {
    return false;
  }

  const nowSeconds =
    Math.floor(Date.now() / 1000);

  if (
    Math.abs(
      nowSeconds - timestampSeconds
    ) > 300
  ) {
    return false;
  }

  const signedPayload =
    `${timestamp}.${req.rawBody.toString("utf8")}`;

  const expectedSignature =
    "sha256=" +
    crypto
      .createHmac(
        "sha256",
        CHATWOOT_WEBHOOK_SECRET
      )
      .update(signedPayload)
      .digest("hex");

  const receivedBuffer =
    Buffer.from(signature);

  const expectedBuffer =
    Buffer.from(expectedSignature);

  if (
    receivedBuffer.length !==
    expectedBuffer.length
  ) {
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

function moveToNextWorkingPeriod(date) {
  const result = new Date(date);

  const hour = result.getHours();

  if (hour < WORK_START_HOUR) {
    result.setHours(
      WORK_START_HOUR,
      0,
      0,
      0
    );

    return result;
  }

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

function calculateWorkingDeadline(
  startDate,
  workingHours
) {
  let current = new Date(startDate);

  let remainingMilliseconds =
    workingHours *
    60 *
    60 *
    1000;

  while (remainingMilliseconds > 0) {

    if (!isWorkingTime(current)) {
      current =
        moveToNextWorkingPeriod(current);

      continue;
    }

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
      remainingMilliseconds <=
      availableToday
    ) {
      current = new Date(
        current.getTime() +
        remainingMilliseconds
      );

      remainingMilliseconds = 0;

      break;
    }

    remainingMilliseconds -=
      availableToday;

    current =
      new Date(endOfWorkingDay);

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

async function classifyMessage({
  content,
  contactName,
  attachments
}) {
  if (!RAPIDROUTER_API_KEY) {
    throw new Error(
      "RAPIDROUTER_API_KEY is not configured"
    );
  }

  const attachmentInfo =
    attachments && attachments.length > 0
      ? `Yes (${attachments.length} attachment(s))`
      : "No";

  const systemPrompt = `
You are an AI message-triage classifier for a Chartered Accountant firm's WhatsApp inbox.

Your job is to classify CLIENT messages according to how urgently the CA office needs to take action.

Return ONLY valid JSON.
Do not return markdown.
Do not return explanations outside JSON.

Allowed priority values:
- CRITICAL
- IMPORTANT
- NORMAL

Rules:

CRITICAL:
Messages that indicate a serious, urgent, deadline-sensitive, legally significant, financially significant, or potentially damaging matter requiring prompt staff attention.

Examples:
- Income Tax / GST / ROC / government notice requiring action
- Hearing or compliance deadline
- Search, survey, attachment, recovery, penalty or prosecution matter
- Bank or major client escalation
- Serious legal or tax issue
- Urgent document/request where delay may cause loss or penalty

IMPORTANT:
Messages requiring meaningful staff action but which are not clearly critical or immediately dangerous.

Examples:
- Tax return / GST return issue
- Client asking for status of important work
- DSC renewal
- Request for documents
- Accounting or compliance problem
- Important client follow-up
- Work that should be handled within the same working day

NORMAL:
Routine, informational, conversational, or low-priority messages that do not require urgent intervention.

Examples:
- Greetings
- Simple acknowledgements
- Routine questions
- General information
- Non-urgent follow-ups
- Casual conversation

IMPORTANT:
Do not classify a message as CRITICAL merely because it mentions a government department, notice, email, or document. Judge the actual urgency and required action.

Return exactly this JSON structure:

{
  "priority": "CRITICAL|IMPORTANT|NORMAL",
  "requires_action": true,
  "category": "short category",
  "confidence": 0.00,
  "reason": "short reason"
}

The requires_action value must be:
- true for CRITICAL and IMPORTANT when staff action is required
- false for NORMAL unless the message clearly requires staff action

confidence must be a number between 0 and 1.
`.trim();

  const userPrompt = `
Client name: ${contactName || "Unknown"}

Client message:
${content || "[No text content]"}

Attachment present:
${attachmentInfo}
`.trim();

  const response = await fetch(
    RAPIDROUTER_URL,
    {
      method: "POST",

      headers: {
        "Content-Type":
          "application/json",

        "Authorization":
          `Bearer ${RAPIDROUTER_API_KEY}`
      },

      body: JSON.stringify({
        model: AI_MODEL,

        temperature: 0,

        messages: [
          {
            role: "system",
            content: systemPrompt
          },
          {
            role: "user",
            content: userPrompt
          }
        ]
      })
    }
  );

  if (!response.ok) {
    const errorText =
      await response.text();

    throw new Error(
      `RapidRouter HTTP ${response.status}: ${errorText}`
    );
  }

  const data =
    await response.json();

  const rawContent =
    data?.choices?.[0]?.message?.content;

  if (!rawContent) {
    throw new Error(
      "RapidRouter returned no message content"
    );
  }

  let cleaned = rawContent.trim();

  // Remove accidental markdown fences.
  cleaned = cleaned
    .replace(/^```json\s*/i, "")
    .replace(/^```\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  let result;

  try {
    result = JSON.parse(cleaned);
  } catch (error) {
    throw new Error(
      `AI returned invalid JSON: ${cleaned}`
    );
  }

  const allowedPriorities = [
    "CRITICAL",
    "IMPORTANT",
    "NORMAL"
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

  if (
    !Number.isFinite(
      result.confidence
    )
  ) {
    result.confidence = 0;
  }

  result.confidence =
    Math.max(
      0,
      Math.min(
        1,
        result.confidence
      )
    );

  return result;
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
  attachments,
  classification
}) {
  const startTime =
    new Date(createdAt);

  const deadline =
    calculateWorkingDeadline(
      startTime,
      SLA_WORKING_HOURS
    );

  const caseData = {
    conversationId,
    messageId,
    content,
    contactName,
    attachments:
      attachments || [],

    priority:
      classification.priority,

    requiresAction:
      classification.requires_action,

    category:
      classification.category,

    confidence:
      classification.confidence,

    reason:
      classification.reason,

    createdAt:
      startTime.toISOString(),

    deadline:
      deadline.toISOString(),

    status: "pending",

    createdAtSystem:
      new Date().toISOString()
  };

  const key =
    String(conversationId);

  pendingCases.set(
    key,
    caseData
  );

  console.log("");
  console.log(
    "========== NEW SLA CASE =========="
  );

  console.log(
    "Conversation:",
    conversationId
  );

  console.log(
    "Message ID:",
    messageId
  );

  console.log(
    "Contact:",
    contactName || "Unknown"
  );

  console.log(
    "Priority:",
    classification.priority
  );

  console.log(
    "Requires action:",
    classification.requires_action
  );

  console.log(
    "Category:",
    classification.category
  );

  console.log(
    "Confidence:",
    classification.confidence
  );

  console.log(
    "AI reason:",
    classification.reason
  );

  console.log(
    "Created:",
    caseData.createdAt
  );

  console.log(
    "Deadline:",
    caseData.deadline
  );

  console.log(
    "Attachments:",
    caseData.attachments.length
  );

  console.log(
    "Status:",
    caseData.status
  );

  console.log(
    "=================================="
  );

  return caseData;
}

// ============================================================
// RESOLVE SLA CASE
// ============================================================

function resolvePendingCase(
  conversationId,
  messageId
) {
  const key =
    String(conversationId);

  const existingCase =
    pendingCases.get(key);

  if (!existingCase) {
    console.log(
      `No pending SLA case for conversation ${conversationId}`
    );

    return;
  }

  existingCase.status =
    "responded";

  existingCase.respondedAt =
    new Date().toISOString();

  existingCase.responseMessageId =
    messageId;

  pendingCases.delete(key);

  console.log("");
  console.log(
    "========== SLA CASE RESOLVED =========="
  );

  console.log(
    "Conversation:",
    conversationId
  );

  console.log(
    "Original message:",
    existingCase.messageId
  );

  console.log(
    "Priority:",
    existingCase.priority
  );

  console.log(
    "Staff response:",
    messageId
  );

  console.log(
    "Responded at:",
    existingCase.respondedAt
  );

  console.log(
    "Status: responded"
  );

  console.log(
    "======================================="
  );
}

// ============================================================
// CHECK OVERDUE CASES
// ============================================================

function checkPendingCases() {
  const now =
    new Date();

  for (
    const [
      conversationId,
      caseData
    ] of pendingCases
  ) {

    if (
      caseData.status !==
      "pending"
    ) {
      continue;
    }

    const deadline =
      new Date(
        caseData.deadline
      );

    if (now >= deadline) {

      caseData.status =
        "escalation_due";

      caseData.escalationDueAt =
        now.toISOString();

      console.log("");
      console.log(
        "========== ESCALATION DUE =========="
      );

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
        caseData.contactName ||
        "Unknown"
      );

      console.log(
        "Priority:",
        caseData.priority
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

      console.log(
        "===================================="
      );

      // WhatsApp alert will be added later.
    }
  }
}

// Check every 30 seconds.
setInterval(
  checkPendingCases,
  30 * 1000
);

// ============================================================
// CHATWOOT WEBHOOK
// ============================================================

app.post(
  "/webhooks/chatwoot",
  async (req, res) => {

    // --------------------------------------------------------
    // SECURITY
    // --------------------------------------------------------

    if (
      !verifyChatwootSignature(req)
    ) {

      console.error(
        "INVALID CHATWOOT WEBHOOK SIGNATURE"
      );

      return res.status(401).json({
        received: false,
        error:
          "Invalid webhook signature"
      });
    }

    const payload =
      req.body || {};

    // --------------------------------------------------------
    // ONLY PROCESS message_created
    // --------------------------------------------------------

    if (
      payload.event &&
      payload.event !==
        "message_created"
    ) {
      return res.status(200).json({
        received: true,
        ignored: true
      });
    }

    // --------------------------------------------------------
    // EXTRACT DATA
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
    console.log(
      "========== CHATWOOT MESSAGE =========="
    );

    console.log(
      "Event:",
      payload.event
    );

    console.log(
      "Message ID:",
      messageId
    );

    console.log(
      "Message Type:",
      messageType
    );

    console.log(
      "Conversation ID:",
      conversationId
    );

    console.log(
      "Contact:",
      contactName
    );

    console.log(
      "Content:",
      content
    );

    console.log(
      "Attachments:",
      attachments.length
    );

    console.log(
      "======================================"
    );

    // --------------------------------------------------------
    // VALIDATION
    // --------------------------------------------------------

    if (
      !conversationId ||
      !messageId
    ) {

      console.log(
        "Missing conversation ID or message ID."
      );

      return res.status(200).json({
        received: true,
        ignored: true,
        reason:
          "Missing conversation/message ID"
      });
    }

    // --------------------------------------------------------
    // CLIENT MESSAGE
    // --------------------------------------------------------

    if (
      messageType === "incoming"
    ) {

      console.log("");
      console.log(
        "AI CLASSIFICATION STARTED..."
      );

      try {

        const classification =
          await classifyMessage({
            content,
            contactName,
            attachments
          });

        console.log("");
        console.log(
          "========== AI CLASSIFICATION =========="
        );

        console.log(
          "Priority:",
          classification.priority
        );

        console.log(
          "Requires action:",
          classification.requires_action
        );

        console.log(
          "Category:",
          classification.category
        );

        console.log(
          "Confidence:",
          classification.confidence
        );

        console.log(
          "Reason:",
          classification.reason
        );

        console.log(
          "======================================="
        );

        // ----------------------------------------------------
        // NORMAL = NO SLA
        // ----------------------------------------------------

        if (
          classification.priority ===
            "NORMAL" ||
          !classification.requires_action
        ) {

          console.log(
            "NORMAL / NO ACTION → SLA NOT STARTED"
          );

          return res.status(200).json({
            received: true,
            processed: true,
            type: "incoming",
            ai: classification,
            sla: "not_started"
          });
        }

        // ----------------------------------------------------
        // CRITICAL / IMPORTANT = START SLA
        // ----------------------------------------------------

        createPendingCase({
          conversationId,
          messageId,
          content,
          createdAt,
          contactName,
          attachments,
          classification
        });

        return res.status(200).json({
          received: true,
          processed: true,
          type: "incoming",
          ai: classification,
          sla: "started"
        });

      } catch (error) {

        console.error("");
        console.error(
          "========== AI CLASSIFICATION ERROR =========="
        );

        console.error(
          error.message
        );

        console.error(
          "=============================================="
        );

        // IMPORTANT:
        // For this pilot, do NOT automatically
        // create an SLA case if the AI fails.
        // We will decide the fallback policy
        // after observing the pilot.

        return res.status(200).json({
          received: true,
          processed: true,
          type: "incoming",
          ai: "error",
          sla: "not_started"
        });
      }
    }

    // --------------------------------------------------------
    // STAFF MESSAGE
    // --------------------------------------------------------

    if (
      messageType === "outgoing"
    ) {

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
    // UNKNOWN TYPE
    // --------------------------------------------------------

    console.log(
      "Unknown message type:",
      messageType
    );

    return res.status(200).json({
      received: true,
      processed: false,
      reason:
        "Unknown message type"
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
      `AI model: ${AI_MODEL}`
    );

    console.log(
      `Working hours: ${WORK_START_HOUR}:00 - ${WORK_END_HOUR}:00`
    );

    console.log(
      `SLA: ${SLA_WORKING_HOURS} working hours`
    );
  }
);
