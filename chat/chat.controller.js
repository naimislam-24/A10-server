// ======================================
// Chat controller — POST /api/chat
// ======================================
//
// Validates the request, asks Gemini for a contextual reply, then attaches
// real, approved doctors from the `user` collection when the reply points at
// a medical department. The controller never invents doctors: every profile
// returned here is a verified CareSync record.

import { ObjectId } from "mongodb";

import {
  CHAT_LIMITS,
  GeminiError,
  generateHealthReply,
} from "./gemini.service.js";

const MESSAGE_REQUIRED = "Please enter a message before sending.";
const MESSAGE_TOO_LONG = `Your message is too long (maximum ${CHAT_LIMITS.maxMessageLength} characters).`;

const escapeRegex = (value) =>
  String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const isObjectIdString = (value) =>
  typeof value === "string" && /^[a-fA-F0-9]{24}$/.test(value);

const mapKey = (value) =>
  value === null || value === undefined
    ? ""
    : String(value).trim().toLowerCase();

const toExperienceYears = (value) => {
  if (value === null || value === undefined || value === "") return null;

  const number =
    typeof value === "number"
      ? value
      : Number(String(value).match(/\d+(\.\d+)?/)?.[0]);

  return Number.isFinite(number) && number >= 0 ? number : null;
};

const toStringList = (value) => {
  if (Array.isArray(value)) {
    return value
      .map((item) => String(item ?? "").trim())
      .filter(Boolean)
      .slice(0, 6);
  }

  if (typeof value === "string" && value.trim()) {
    return value
      .split(/[,;\n]/)
      .map((item) => item.trim())
      .filter(Boolean)
      .slice(0, 6);
  }

  return [];
};

const normalizeVerificationStatus = (value) => {
  const status = String(value ?? "").trim().toLowerCase();

  if (["approved", "verified", "active"].includes(status)) return "approved";
  if (["rejected", "declined", "denied"].includes(status)) return "rejected";

  return "pending";
};

const getReviewRating = (doc) => {
  const rating = Number(doc?.rating ?? doc?.stars ?? doc?.score);

  return Number.isFinite(rating) && rating > 0 && rating <= 5 ? rating : null;
};

/**
 * Reads `message` + `conversationHistory` from the body. Returns either the
 * normalised payload or an error message the route should send as a 400.
 */
export const validateChatRequest = (body = {}) => {
  const rawMessage = body?.message;

  if (typeof rawMessage !== "string" || !rawMessage.trim()) {
    return { error: MESSAGE_REQUIRED };
  }

  const message = rawMessage.trim();

  if (message.length > CHAT_LIMITS.maxMessageLength) {
    return { error: MESSAGE_TOO_LONG };
  }

  if (
    body.conversationHistory !== undefined &&
    !Array.isArray(body.conversationHistory)
  ) {
    return { error: "Invalid conversation history." };
  }

  const conversationHistory = Array.isArray(body.conversationHistory)
    ? body.conversationHistory
        .filter(
          (entry) =>
            entry &&
            (entry.role === "user" || entry.role === "assistant") &&
            typeof entry.content === "string" &&
            entry.content.trim().length > 0,
        )
        .map((entry) => ({
          role: entry.role,
          content: entry.content
            .slice(0, CHAT_LIMITS.maxHistoryEntryLength)
            .trim(),
        }))
        .slice(-CHAT_LIMITS.maxHistoryMessages)
    : [];

  return { message, conversationHistory };
};

/** Creates the chat handlers bound to the shared MongoDB collections. */
export function createChatController({ userCollection, reviewsCollection }) {
  /**
   * Distinct departments of approved, non-suspended doctors. Feeded to Gemini
   * so it can only recommend departments that actually exist on CareSync.
   */
  const getAvailableDepartments = async () => {
    const rows = await userCollection
      .aggregate([
        {
          $match: {
            role: { $regex: /^\s*doctor\s*$/i },
            verificationStatus: { $regex: /^\s*(approved|verified|active)\s*$/i },
            $expr: {
              $ne: [
                { $toLower: { $ifNull: ["$accountStatus", "active"] } },
                "suspended",
              ],
            },
          },
        },
        {
          $project: {
            department: { $trim: { input: { $ifNull: ["$department", ""] } } },
          },
        },
        { $match: { department: { $ne: "" } } },
        {
          $group: {
            _id: { $toLower: "$department" },
            department: { $first: "$department" },
          },
        },
      ])
      .toArray();

    return rows
      .map((row) => String(row.department || "").trim())
      .filter(Boolean)
      .sort((a, b) => a.localeCompare(b));
  };

  /**
   * Maps the department names Gemini returned onto real CareSync departments.
   * Unknown departments are dropped so a hallucinated specialty can never
   * produce a query or a misleading label.
   */
  const matchDepartments = (requested = [], available = []) => {
    const matched = [];

    for (const name of requested) {
      const key = String(name || "").trim().toLowerCase();
      if (!key) continue;

      const exact = available.find(
        (department) => department.toLowerCase() === key,
      );
      const partial =
        exact ??
        available.find(
          (department) =>
            department.toLowerCase().includes(key) ||
            key.includes(department.toLowerCase()),
        );

      if (partial && !matched.includes(partial)) matched.push(partial);
    }

    return matched.slice(0, 2);
  };

  /**
   * Fallback used only when the model ignored the JSON contract: picks up
   * department names literally written in the answer.
   */
  const matchDepartmentsFromText = (text = [], available = []) => {
    const haystack = String(text).toLowerCase();

    return available
      .filter((department) => {
        const pattern = new RegExp(
          `\\b${escapeRegex(department.toLowerCase())}\\b`,
          "i",
        );

        return pattern.test(haystack);
      })
      .slice(0, 2);
  };

  /** Approved doctors for the matched departments, ratings from `reviews`. */
  const findRecommendedDoctors = async (departments) => {
    if (!departments.length) return [];

    const doctors = await userCollection
      .find({
        $and: [
          { role: { $regex: /^\s*doctor\s*$/i } },
          {
            verificationStatus: {
              $regex: /^\s*(approved|verified|active)\s*$/i,
            },
          },
          {
            $expr: {
              $ne: [
                { $toLower: { $ifNull: ["$accountStatus", "active"] } },
                "suspended",
              ],
            },
          },
          {
            department: {
              $in: departments.map(
                (department) =>
                  new RegExp(`^\\s*${escapeRegex(department)}\\s*$`, "i"),
              ),
            },
          },
        ],
      })
      .project({
        name: 1,
        image: 1,
        department: 1,
        specialtyTitle: 1,
        clinic: 1,
        city: 1,
        consultationFee: 1,
        verificationStatus: 1,
        verifiedSpecialist: 1,
        experienceYears: 1,
        yearsOfExperience: 1,
        experience: 1,
        qualifications: 1,
        medicalQualifications: 1,
        education: 1,
      })
      .sort({ name: 1 })
      .limit(6)
      .toArray();

    if (!doctors.length) return [];

    // Same rating rules as the public doctor directory: only valid 1-5
    // ratings count, and unrated doctors stay `null` instead of a made-up 0.
    const reviewDocs = await reviewsCollection
      .find({
        doctorId: {
          $in: doctors.flatMap((doctor) => {
            const id = String(doctor._id);

            // `reviews.doctorId` may be stored as ObjectId or as its string.
            return isObjectIdString(id) ? [id, new ObjectId(id)] : [];
          }),
        },
      })
      .project({ doctorId: 1, rating: 1, stars: 1, score: 1 })
      .toArray();

    const ratingsByDoctor = new Map();

    for (const doc of reviewDocs) {
      const rating = getReviewRating(doc);
      if (rating === null) continue;

      const key = mapKey(doc.doctorId);
      const bucket = ratingsByDoctor.get(key) || { sum: 0, count: 0 };
      bucket.sum += rating;
      bucket.count += 1;
      ratingsByDoctor.set(key, bucket);
    }

    return doctors.map((doctor) => {
      const stats = ratingsByDoctor.get(mapKey(doctor._id));

      return {
        id: String(doctor._id),
        name: doctor.name || "Doctor",
        image: doctor.image || null,
        specialty: doctor.department || doctor.specialtyTitle || "",
        specialtyTitle: doctor.specialtyTitle || "",
        department: doctor.department || "",
        clinic: doctor.clinic || "",
        city: doctor.city || "",
        consultationFee: doctor.consultationFee || "",
        experienceYears: toExperienceYears(
          doctor.experienceYears ?? doctor.yearsOfExperience ?? doctor.experience,
        ),
        qualifications: toStringList(
          doctor.qualifications ??
            doctor.medicalQualifications ??
            doctor.education,
        ),
        rating: stats ? Math.round((stats.sum / stats.count) * 10) / 10 : null,
        reviewCount: stats?.count ?? 0,
        verificationStatus: normalizeVerificationStatus(
          doctor.verificationStatus,
        ),
        verified:
          normalizeVerificationStatus(doctor.verificationStatus) === "approved" ||
          doctor.verifiedSpecialist === true,
      };
    });
  };

  /** POST /api/chat — authenticated for every CareSync role. */
  const handleChat = async (req, res) => {
    try {
      const { error, message, conversationHistory } = validateChatRequest(
        req.body || {},
      );

      if (error) {
        return res.status(400).json({ success: false, message: error });
      }

      const availableDepartments = await getAvailableDepartments();

      const { reply, recommendedDepartments, parsed } =
        await generateHealthReply({
          message,
          conversationHistory,
          availableDepartments,
        });

      const requested = parsed
        ? recommendedDepartments
        : matchDepartmentsFromText(reply, availableDepartments);

      const departments = matchDepartments(requested, availableDepartments);

      const doctors = await findRecommendedDoctors(departments);

      res.status(200).json({
        success: true,
        message: "Reply generated successfully",
        data: {
          reply,
          doctors,
          recommendedDepartments: departments,
          timestamp: new Date().toISOString(),
        },
      });
    } catch (error) {
      if (error instanceof GeminiError) {
        if (error.code !== "upstream_error") {
          console.warn(`Chat request failed (${error.code}):`, error.message);
        } else {
          console.error("Chat Gemini error:", error.message);
        }

        return res.status(error.status).json({
          success: false,
          message: error.message,
        });
      }

      console.error("Chat error:", error);

      res.status(500).json({
        success: false,
        message: "Something went wrong while processing your message.",
      });
    }
  };

  return { handleChat };
}
