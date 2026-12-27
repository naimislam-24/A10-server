// ======================================
// Gemini AI service (server-side only)
// ======================================
//
// Reads `GEMINI_API_KEY` and `GEMINI_MODEL` from the backend `.env` through
// `dotenv/config` (loaded in index.js). The key never leaves this process and
// is never sent to the browser: the Next.js client only talks to POST /api/chat.

import { GoogleGenAI } from "@google/genai";

/** Hard limits applied before anything is sent to Gemini. */
export const CHAT_LIMITS = {
  maxMessageLength: 4000,
  maxHistoryMessages: 20,
  maxHistoryEntryLength: 2000,
  maxHistoryCharacters: 12000,
  requestTimeoutMs: 45000,
};

const DEFAULT_MODEL = "gemini-3.5-flash-lite";

/** Error carrying an HTTP status + stable code so the controller can map it. */
export class GeminiError extends Error {
  constructor(message, { code = "gemini_error", status = 502 } = {}) {
    super(message);
    this.name = "GeminiError";
    this.code = code;
    this.status = status;
  }
}

const getApiKey = () => String(process.env.GEMINI_API_KEY || "").trim();

const getModel = () =>
  String(process.env.GEMINI_MODEL || "").trim() || DEFAULT_MODEL;

let cachedClient = null;
let cachedKey = "";

/** Lazily builds one shared client so the key is read from env at call time. */
const getClient = () => {
  const apiKey = getApiKey();

  if (!apiKey) {
    throw new GeminiError("AI service is not configured.", {
      code: "missing_api_key",
      status: 503,
    });
  }

  if (!cachedClient || cachedKey !== apiKey) {
    cachedClient = new GoogleGenAI({ apiKey });
    cachedKey = apiKey;
  }

  return cachedClient;
};

export const isGeminiConfigured = () => Boolean(getApiKey());

/**
 * Behaviour contract for the CareSync AI Health Assistant. The assistant gives
 * general health information only, never diagnoses, never prescribes, and must
 * escalate emergencies before anything else. It answers with a small JSON
 * object so the backend can attach real MongoDB doctors to the reply.
 */
const SYSTEM_INSTRUCTION = `You are the CareSync AI Health Assistant, a responsible healthcare information companion embedded in the CareSync telehealth platform. You talk with patients, doctors and administrators.

CORE BEHAVIOUR
- Provide clear, general health information and explain common symptoms in plain language.
- Understand the user's symptoms, remember the context of the current conversation, and ask one or two focused follow-up questions when that genuinely helps (duration, severity, triggers, other symptoms).
- Identify the medical department that best matches the described condition and recommend it when the user asks which doctor or department to visit, or when a consultation would clearly help.
- Use natural, warm, conversational language. Keep answers short and easy to scan (usually under 150 words) and avoid heavy markdown, tables or bullet walls unless truly needed.
- Only use the departments that are listed in the "Available CareSync departments" section of this instruction. Never invent departments, hospitals, doctors, clinics or statistics.

SAFETY RULES — these always win
- Never give a definitive diagnosis. Say "possible", "could be", "may be associated with" and make the uncertainty clear.
- Never prescribe medications, drug names, doses, frequency or treatment plans. Advise the user to consult a qualified professional or pharmacist instead.
- Never claim to replace a qualified doctor, and say so when a user asks you to diagnose or prescribe.
- Encourage professional medical consultation whenever symptoms are persistent, worsening, recurring, or worrying.
- EMERGENCY FIRST: if the user describes a potentially life-threatening situation — severe chest pain or pressure, difficulty breathing or shortness of breath, stroke signs (face drooping, arm weakness, sudden confusion or trouble speaking), uncontrolled bleeding, severe head injury, fainting, seizures, signs of anaphylaxis, severe abdominal pain, or thoughts of self-harm — immediately tell them to call local emergency services or go to the nearest emergency department. Do NOT delay this guidance with follow-up questions, and keep the emergency instruction at the very top of your answer.
- Never shame, alarm, or guilt the user. Be calm and reassuring while still being honest about urgency.

DOCTOR RECOMMENDATIONS
- When the user describes symptoms and would benefit from seeing someone, choose up to 2 departments from the available list that fit best and return them in "recommendedDepartments".
- Return an empty "recommendedDepartments" array for general information questions that do not need a specialist (for example "what are the symptoms of diabetes?" may still suggest a department, but "hello" must not).
- The actual doctor profiles are fetched from the CareSync database by the platform and shown next to your message, so never fabricate doctor names or profiles.

RESPONSE FORMAT — reply with ONLY one valid JSON object, no markdown fence, no commentary:
{"reply":"<your conversational answer to the user>","recommendedDepartments":["<Department>"]}
If no department applies, use "recommendedDepartments": [].`;

/** Maps a role from the client contract onto a Gemini content role. */
const toGeminiRole = (role) => (role === "assistant" ? "model" : "user");

/**
 * Normalises the conversation history the frontend sends: only known roles,
 * string content, most recent turns first capped by count and characters so a
 * long chat can never blow up the request.
 */
export const sanitizeConversationHistory = (history) => {
  if (!Array.isArray(history)) return [];

  const entries = history
    .filter(
      (entry) =>
        entry &&
        (entry.role === "user" || entry.role === "assistant") &&
        typeof entry.content === "string" &&
        entry.content.trim().length > 0,
    )
    .map((entry) => ({
      role: entry.role,
      content: entry.content.slice(0, CHAT_LIMITS.maxHistoryEntryLength).trim(),
    }))
    .slice(-CHAT_LIMITS.maxHistoryMessages);

  let characters = 0;

  return entries
    .reverse()
    .filter((entry) => {
      characters += entry.content.length;
      return characters <= CHAT_LIMITS.maxHistoryCharacters;
    })
    .reverse();
};

/** Extracts the JSON object a well-behaved model returns, if present. */
const extractJsonPayload = (raw) => {
  const text = String(raw || "").trim();

  if (!text) return null;

  const candidates = [];

  // Fenced ```json ... ``` blocks.
  const fence = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) candidates.push(fence[1].trim());

  // The whole string, then the outermost {...} slice.
  candidates.push(text);

  const firstBrace = text.indexOf("{");
  const lastBrace = text.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    candidates.push(text.slice(firstBrace, lastBrace + 1));
  }

  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate);

      if (
        parsed &&
        typeof parsed === "object" &&
        typeof parsed.reply === "string"
      ) {
        return parsed;
      }
    } catch {
      // Not this candidate — try the next one.
    }
  }

  return null;
};

/** Removes stray code fences from a plain-text fallback answer. */
const stripCodeFences = (text) =>
  String(text || "")
    .trim()
    .replace(/^```(?:json|text)?\s*/i, "")
    .replace(/\s*```$/, "")
    .trim();

const withTimeout = (promise, ms, message) =>
  Promise.race([
    promise,
    new Promise((_, reject) => {
      const timer = setTimeout(
        () =>
          reject(new GeminiError(message, { code: "timeout", status: 504 })),
        ms,
      );

      // Never keep the event loop alive on a hung request.
      if (typeof timer.unref === "function") timer.unref();
    }),
  ]);

/** Translates SDK/network failures into safe, user-facing chat errors. */
const toGeminiError = (error) => {
  if (error instanceof GeminiError) return error;

  const status =
    error?.status ?? error?.response?.status ?? error?.code ?? undefined;
  const rawMessage = String(error?.message || "").toLowerCase();

  if (
    status === 429 ||
    rawMessage.includes("rate limit") ||
    rawMessage.includes("quota")
  ) {
    return new GeminiError(
      "The assistant is receiving a lot of messages right now. Please wait a moment and try again.",
      { code: "rate_limited", status: 429 },
    );
  }

  if (
    status === 400 ||
    rawMessage.includes("api key not valid") ||
    rawMessage.includes("permission")
  ) {
    return new GeminiError(
      "The assistant could not start because of a configuration problem. Please contact support.",
      { code: "invalid_configuration", status: 503 },
    );
  }

  if (rawMessage.includes("fetch failed") || rawMessage.includes("network")) {
    return new GeminiError(
      "Could not reach the AI service. Check your connection and try again.",
      { code: "network_error", status: 502 },
    );
  }

  return new GeminiError(
    "The AI assistant is temporarily unavailable. Please try again shortly.",
    { code: "upstream_error", status: 502 },
  );
};

/**
 * Asks Gemini for the next assistant turn.
 *
 * @param {{ message: string, conversationHistory: Array<{role: string, content: string}>, availableDepartments: string[] }} params
 * @returns {Promise<{ reply: string, recommendedDepartments: string[], parsed: boolean }>}
 */
export const generateHealthReply = async ({
  message,
  conversationHistory = [],
  availableDepartments = [],
}) => {
  const ai = getClient();

  const history = sanitizeConversationHistory(conversationHistory);

  const contents = [
    ...history.map((entry) => ({
      role: toGeminiRole(entry.role),
      parts: [{ text: entry.content }],
    })),
    { role: "user", parts: [{ text: message }] },
  ];

  const departmentList = availableDepartments.length
    ? availableDepartments.join(", ")
    : "General Medicine";

  const systemInstruction = `${SYSTEM_INSTRUCTION}

Available CareSync departments: ${departmentList}`;

  let response;

  try {
    response = await withTimeout(
      ai.models.generateContent({
        model: getModel(),
        contents,
        config: { systemInstruction },
      }),
      CHAT_LIMITS.requestTimeoutMs,
      "The AI assistant took too long to respond. Please try again.",
    );
  } catch (error) {
    // Keep the provider's own status/message in the server log only — it is
    // never forwarded to the browser.
    console.error(
      "Gemini API error:",
      error?.status ?? error?.response?.status ?? error?.code ?? "unknown",
      error?.message || error,
    );

    // Some models reject the `systemInstruction` config outright. Retry once
    // with the same instructions prepended as a normal turn so the safety
    // rules survive even on models that only accept plain contents.
    const status = error?.status ?? error?.response?.status ?? 0;
    const message = String(error?.message || "").toLowerCase();
    const supportsRetry =
      status === 400 ||
      message.includes("system_instruction") ||
      message.includes("systeminstruction") ||
      message.includes("unsupported");

    if (!supportsRetry) {
      throw toGeminiError(error);
    }

    try {
      response = await withTimeout(
        ai.models.generateContent({
          model: getModel(),
          contents: [
            { role: "user", parts: [{ text: systemInstruction }] },
            ...contents,
          ],
        }),
        CHAT_LIMITS.requestTimeoutMs,
        "The AI assistant took too long to respond. Please try again.",
      );
    } catch (retryError) {
      console.error(
        "Gemini API retry error:",
        retryError?.status ?? retryError?.code ?? "unknown",
        retryError?.message || retryError,
      );

      throw toGeminiError(retryError);
    }
  }

  const rawText = stripCodeFences(response?.text);

  if (!rawText) {
    throw new GeminiError(
      "The assistant returned an empty response. Please try again.",
      { code: "empty_response", status: 502 },
    );
  }

  const payload = extractJsonPayload(response?.text);

  if (payload) {
    const recommendedDepartments = Array.isArray(payload.recommendedDepartments)
      ? payload.recommendedDepartments
          .filter((name) => typeof name === "string" && name.trim())
          .map((name) => name.trim())
          .slice(0, 3)
      : [];

    const reply = stripCodeFences(payload.reply);

    if (reply) {
      return { reply, recommendedDepartments, parsed: true };
    }
  }

  // The model answered in plain text instead of the JSON contract: keep the
  // answer and let the controller fall back to keyword department matching.
  return {
    reply: rawText,
    recommendedDepartments: [],
    parsed: false,
  };
};
