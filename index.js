import crypto from "node:crypto";
import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import PDFDocument from "pdfkit";
import Stripe from "stripe";
import "dotenv/config";

import { createChatRouter } from "./chat/chat.routes.js";

const PORT = process.env.PORT || 5000;

// Stripe powers the Checkout payment flow. The webhook only needs
// `STRIPE_WEBHOOK_SECRET` for signature verification; `STRIPE_SECRET_KEY` is
// optional here and lets Express re-verify a Checkout Session directly
// (e.g. from POST /api/payments/verify) instead of only via webhooks.
const stripeWebhookSecret = String(
  process.env.STRIPE_WEBHOOK_SECRET || "",
).trim();
const stripeClient = process.env.STRIPE_SECRET_KEY
  ? new Stripe(process.env.STRIPE_SECRET_KEY)
  : null;
// `constructEvent()` is pure cryptography and never calls the Stripe API, so
// a placeholder key keeps webhook verification working when only the webhook
// secret is configured on this server.
const stripeVerifier =
  stripeClient ?? new Stripe("sk_placeholder_webhook_only");

const app = express();

// ======================================
// Middleware
// ======================================

app.use(
  cors({
    origin: process.env.CLIENT_URL || `${process.env.CLIENT_URL}`,
    credentials: true,
  }),
);

// Stripe verifies its webhook signature over the exact raw request body, so
// this path is parsed as a Buffer before the global JSON parser runs
// (body-parser skips any request it has already read).
app.use("/api/payments/webhook", express.raw({ type: "application/json" }));

app.use(express.json());

// ======================================
// MongoDB Connection
// ======================================

const client = new MongoClient(process.env.MONGODB_URI);

export async function connectToMongoDB() {
  try {
    await client.connect();

    console.log("You successfully connected to MongoDB!");

    return client;
  } catch (err) {
    console.error("MongoDB connection error:", err);
    process.exit(1);
  }
}

const connectedClient = await connectToMongoDB();

const db = connectedClient.db("caresync");

const usersvendorcollection = db.collection("usersvendor");
const userCollection = db.collection("user");

const slotsCollection = db.collection("consultationSlots");
const appointmentsCollection = db.collection("appointments");
const transactionsCollection = db.collection("transactions");
const reviewsCollection = db.collection("reviews");

// Keep patient-scoped dashboard queries fast as appointment and transaction data grows.
const ensurePatientDashboardIndexes = async () => {
  try {
    await Promise.all([
      appointmentsCollection.createIndex({ patientId: 1, createdAt: -1 }),
      appointmentsCollection.createIndex({ slotId: 1 }),
      transactionsCollection.createIndex({ patientId: 1, createdAt: -1 }),
      transactionsCollection.createIndex({ userId: 1, createdAt: -1 }),
    ]);
  } catch (error) {
    console.warn(
      "Could not ensure patient dashboard indexes:",
      error?.message || error,
    );
  }
};

// Admin list/analytics queries filter and sort the same collections, so they
// get their own covering indexes before the admin dashboard is used.
const ensureAdminIndexes = async () => {
  try {
    await Promise.all([
      userCollection.createIndex({ role: 1, verificationStatus: 1 }),
      userCollection.createIndex({ role: 1, createdAt: -1 }),
      appointmentsCollection.createIndex({ status: 1, createdAt: -1 }),
      appointmentsCollection.createIndex({ date: 1 }),
      transactionsCollection.createIndex({ paymentStatus: 1, createdAt: -1 }),
      transactionsCollection.createIndex({ transactionId: 1 }),
      transactionsCollection.createIndex({ stripeSessionId: 1 }),
    ]);
  } catch (error) {
    console.warn(
      "Could not ensure admin dashboard indexes:",
      error?.message || error,
    );
  }
};

// Booking flow indexes: one active booking per consultation slot, fast
// doctor-scoped booking requests, and ordered public slot/review lookups.
// The partial unique index is the database-level guard against two active
// bookings holding the same slot (`bookingActive` is set to false on cancel).
const ensureBookingIndexes = async () => {
  try {
    await Promise.all([
      appointmentsCollection.createIndex({ doctorId: 1, createdAt: -1 }),
      appointmentsCollection.createIndex(
        { slotId: 1 },
        {
          unique: true,
          partialFilterExpression: { bookingActive: true },
          name: "unique_active_booking_per_slot",
        },
      ),
      slotsCollection.createIndex({ doctorId: 1, date: 1, startTime: 1 }),
      reviewsCollection.createIndex({ doctorId: 1, createdAt: -1 }),
    ]);
  } catch (error) {
    console.warn("Could not ensure booking indexes:", error?.message || error);
  }
};

// Reviews are written by patients only after a completed, paid consultation,
// so the database itself enforces "one review per appointment": the partial
// unique index below rejects a second document for the same appointment even
// if two requests race past the API-level duplicate check. Documents without
// an `appointmentId` (legacy/seeded review shapes) are excluded from the index
// so they can never block a legitimate review.
// Existing duplicates are reported (never deleted) before creating the index.
const ensureReviewIndexes = async () => {
  try {
    const duplicates = await reviewsCollection
      .aggregate([
        { $match: { appointmentId: { $exists: true, $ne: null } } },
        {
          $group: {
            _id: { $toLower: { $toString: "$appointmentId" } },
            reviewIds: { $push: { $toString: "$_id" } },
            count: { $sum: 1 },
          },
        },
        { $match: { count: { $gt: 1 } } },
      ])
      .toArray();

    if (duplicates.length) {
      console.warn(
        "Existing duplicate reviews found; unique_review_per_appointment index was NOT created (no data deleted):",
        JSON.stringify(duplicates),
      );
      await reviewsCollection.createIndex({ patientId: 1, createdAt: -1 });
      return;
    }

    await Promise.all([
      reviewsCollection.createIndex(
        { appointmentId: 1 },
        {
          unique: true,
          partialFilterExpression: { appointmentId: { $exists: true } },
          name: "unique_review_per_appointment",
        },
      ),
      reviewsCollection.createIndex({ patientId: 1, createdAt: -1 }),
    ]);
  } catch (error) {
    console.warn("Could not ensure review indexes:", error?.message || error);
  }
};

await ensurePatientDashboardIndexes();
await ensureAdminIndexes();
await ensureBookingIndexes();
await ensureReviewIndexes();

// ======================================
// Better Auth JWT Verification
// ======================================

const AUTH_JWKS_TTL_MS = 5 * 60 * 1000;

let cachedJwks = { keys: [], fetchedAt: 0 };

const normalizeEmail = (value) => {
  const raw = Array.isArray(value) ? value[0] : value;

  return raw ? raw.toString().trim().toLowerCase() : "";
};

/**
 * Loads the Better Auth signing keys from the shared `caresync` database (the
 * `jwks` collection written by the jwt() plugin in the Next.js app).
 */
const loadJwks = async (forceRefresh = false) => {
  if (
    !forceRefresh &&
    cachedJwks.keys.length &&
    Date.now() - cachedJwks.fetchedAt < AUTH_JWKS_TTL_MS
  ) {
    return cachedJwks.keys;
  }

  const docs = await db.collection("jwks").find({}).toArray();
  const keys = [];

  for (const doc of docs) {
    try {
      const jwk =
        typeof doc.publicKey === "string"
          ? JSON.parse(doc.publicKey)
          : doc.publicKey;

      keys.push({
        kid: String(doc._id),
        key: crypto.createPublicKey({ key: jwk, format: "jwk" }),
      });
    } catch (error) {
      console.error("Skipping invalid JWKS key:", error?.message);
    }
  }

  cachedJwks = { keys, fetchedAt: Date.now() };

  return keys;
};

const decodeJwtPart = (part) =>
  JSON.parse(Buffer.from(part, "base64url").toString("utf8"));

/** Verifies a Better Auth JWT (EdDSA) and returns its payload, or null. */
const verifyAuthToken = async (token) => {
  const parts = String(token || "").split(".");

  if (parts.length !== 3) return null;

  try {
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    const header = decodeJwtPart(encodedHeader);
    const payload = decodeJwtPart(encodedPayload);

    if (header?.alg !== "EdDSA") return null;

    let keys = await loadJwks();
    let keyEntry = keys.find((entry) => entry.kid === header.kid);

    if (!keyEntry) {
      // The signing keys may have rotated since they were cached.
      keys = await loadJwks(true);
      keyEntry = keys.find((entry) => entry.kid === header.kid);
    }

    if (!keyEntry) return null;

    const signatureValid = crypto.verify(
      null,
      Buffer.from(`${encodedHeader}.${encodedPayload}`),
      keyEntry.key,
      Buffer.from(encodedSignature, "base64url"),
    );

    if (!signatureValid) return null;

    if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now()) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
};

// ======================================
// Doctor Verification
// ======================================

const verifyDoctor = async (req, res, next) => {
  try {
    // The doctor workspace sends `Authorization: Bearer <Better Auth JWT>`.
    // Require and verify it so a caller can only act as the signed-in doctor.
    const authorization = req.headers.authorization || "";
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);

    if (!bearerMatch) {
      return res.status(401).json({
        success: false,
        message: "Authentication required. Please sign in again.",
      });
    }

    const tokenPayload = await verifyAuthToken(bearerMatch[1].trim());

    if (!tokenPayload) {
      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please sign in again.",
      });
    }

    // Express 5 leaves `req.body` undefined for GET/DELETE requests, so the
    // email may come from the body (POST/PATCH) or the query string (GET/DELETE).
    const email = normalizeEmail(
      req.body?.email || req.query.email || tokenPayload?.email,
    );

    if (!email) {
      return res.status(400).json({
        success: false,
        message: "Doctor email is required",
      });
    }

    const tokenEmail = normalizeEmail(tokenPayload?.email);

    if (tokenEmail && tokenEmail !== email) {
      return res.status(403).json({
        success: false,
        message: "You can only manage your own consultation slots",
      });
    }

    const doctorQuery =
      tokenPayload?.sub && ObjectId.isValid(String(tokenPayload.sub))
        ? { _id: new ObjectId(String(tokenPayload.sub)), role: "doctor" }
        : { email, role: "doctor" };

    const doctor = await userCollection.findOne(doctorQuery);

    if (!doctor) {
      return res.status(404).json({
        success: false,
        message: "Doctor profile not found",
      });
    }

    // A suspended doctor must not create or change bookable slots, which
    // keeps them from appearing as available for new appointments. Existing
    // appointment records are never touched by suspension.
    if (
      String(doctor.accountStatus || "")
        .trim()
        .toLowerCase() === "suspended"
    ) {
      return res.status(403).json({
        success: false,
        message: "This doctor account is suspended and cannot manage slots",
      });
    }

    if (!doctor.clinic) {
      return res.status(400).json({
        success: false,
        message: "Doctor clinic affiliation not found",
      });
    }

    req.doctor = {
      doctorId: doctor._id,
      doctorName: doctor.name,
      clinicId: doctor.clinic,
      email: doctor.email,
    };

    next();
  } catch (error) {
    console.error("Doctor verification error:", error);

    res.status(500).json({
      success: false,
      message: "Doctor verification failed",
    });
  }
};

// ======================================
// Signed-in User Verification (any role)
// ======================================

/**
 * Resolves the Better Auth JWT to the caller's own record in `user`. Used by
 * profile settings endpoints where every role (patient, doctor, admin) may
 * read and update only their own profile.
 */
const verifyAuthenticatedUser = async (req, res, next) => {
  try {
    const authorization = req.headers.authorization || "";
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);

    if (!bearerMatch) {
      return res.status(401).json({
        success: false,
        message: "Authentication required. Please sign in again.",
      });
    }

    const tokenPayload = await verifyAuthToken(bearerMatch[1].trim());

    if (!tokenPayload) {
      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please sign in again.",
      });
    }

    const sub = tokenPayload?.sub ? String(tokenPayload.sub) : "";
    const tokenEmail = normalizeEmail(tokenPayload?.email);

    let user = null;

    if (sub) {
      user = await userCollection.findOne({
        _id: { $in: objectIdVariants(sub) },
      });
    }

    if (!user && tokenEmail) {
      user = await findUserByEmail(tokenEmail);
    }

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User profile not found",
      });
    }

    req.authUser = user;

    next();
  } catch (error) {
    console.error("User verification error:", error);

    res.status(500).json({
      success: false,
      message: "User verification failed",
    });
  }
};

// ======================================
// Helper Functions
// ======================================

const getToday = () => {
  return new Date().toLocaleDateString("en-CA", {
    timeZone: "Asia/Dhaka",
  });
};

const isValidTime = (time) => {
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(time);
};

const validateSlot = (data = {}) => {
  const { date, startTime, endTime, fee, mode } = data || {};

  if (!date || !startTime || !endTime || fee === undefined || !mode) {
    return "All fields are required";
  }

  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return "Invalid date format";
  }

  const parsedDate = new Date(`${date}T00:00:00Z`);

  if (
    Number.isNaN(parsedDate.getTime()) ||
    parsedDate.toISOString().slice(0, 10) !== date
  ) {
    return "Invalid calendar date";
  }

  if (date < getToday()) {
    return "Cannot select a past date";
  }

  if (!isValidTime(startTime) || !isValidTime(endTime)) {
    return "Invalid time format";
  }

  if (startTime >= endTime) {
    return "End time must be after start time";
  }

  if (typeof fee !== "number" || !Number.isFinite(fee) || fee < 0) {
    return "Invalid consultation fee";
  }

  if (!["Online", "In-Person"].includes(mode)) {
    return "Invalid consultation mode";
  }

  return null;
};

// ======================================
// Overlap Checking
// ======================================

const checkSlotOverlap = async (
  doctorId,
  date,
  startTime,
  endTime,
  excludeId = null,
) => {
  const query = {
    doctorId,
    date,
    startTime: { $lt: endTime },
    endTime: { $gt: startTime },
  };

  if (excludeId) {
    query._id = { $ne: excludeId };
  }

  return await slotsCollection.findOne(query);
};

// ======================================
// CREATE SLOT
// POST /api/slots
// ======================================

app.post("/api/slots", verifyDoctor, async (req, res) => {
  try {
    const validationError = validateSlot(req.body);

    if (validationError) {
      return res.status(400).json({
        success: false,
        message: validationError,
      });
    }

    const { date, startTime, endTime, fee, mode } = req.body;

    const { doctorId, doctorName, clinicId } = req.doctor;

    const overlapping = await checkSlotOverlap(
      doctorId,
      date,
      startTime,
      endTime,
    );

    if (overlapping) {
      return res.status(409).json({
        success: false,
        message: "This time slot overlaps with an existing slot",
      });
    }

    const newSlot = {
      doctorId,
      doctorName,
      clinicId,
      date,
      startTime,
      endTime,
      fee,
      mode,
      status: "Available",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await slotsCollection.insertOne(newSlot);

    res.status(201).json({
      success: true,
      message: "Consultation slot created successfully",
      data: {
        ...newSlot,
        _id: result.insertedId,
      },
    });
  } catch (error) {
    console.error("Create slot error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to create consultation slot",
    });
  }
});

// ======================================
// GET DOCTOR SLOTS
// GET /api/slots/my-slots
// ======================================

app.get("/api/slots/my-slots", verifyDoctor, async (req, res) => {
  try {
    const page = Math.max(1, Number(req.query.page) || 1);

    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));

    const search = String(req.query.search || "").trim();

    const doctorId = req.doctor.doctorId;

    const query = { doctorId };

    if (search) {
      const escapedSearch = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      query.$or = [
        {
          date: {
            $regex: escapedSearch,
            $options: "i",
          },
        },
        {
          mode: {
            $regex: escapedSearch,
            $options: "i",
          },
        },
        {
          status: {
            $regex: escapedSearch,
            $options: "i",
          },
        },
      ];
    }

    const skip = (page - 1) * limit;

    const [slots, total] = await Promise.all([
      slotsCollection
        .find(query)
        .sort({ date: 1, startTime: 1 })
        .skip(skip)
        .limit(limit)
        .toArray(),

      slotsCollection.countDocuments(query),
    ]);

    res.status(200).json({
      success: true,
      message: "Slots retrieved successfully",
      data: {
        slots,
        pagination: {
          total,
          page,
          limit,
          totalPages: Math.ceil(total / limit),
        },
      },
    });
  } catch (error) {
    console.error("Get slots error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve slots",
    });
  }
});

// ======================================
// UPDATE SLOT
// PATCH /api/slots/:id
// ======================================

app.patch("/api/slots/:id", verifyDoctor, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid slot ID",
      });
    }

    const validationError = validateSlot(req.body);

    if (validationError) {
      return res.status(400).json({
        success: false,
        message: validationError,
      });
    }

    const doctorId = req.doctor.doctorId;

    const slot = await slotsCollection.findOne({
      _id: new ObjectId(id),
      doctorId,
    });

    if (!slot) {
      return res.status(404).json({
        success: false,
        message: "Slot not found",
      });
    }

    if (slot.status === "Booked") {
      return res.status(400).json({
        success: false,
        message: "Booked slots cannot be updated",
      });
    }

    const { date, startTime, endTime, fee, mode } = req.body;

    const overlapping = await checkSlotOverlap(
      doctorId,
      date,
      startTime,
      endTime,
      new ObjectId(id),
    );

    if (overlapping) {
      return res.status(409).json({
        success: false,
        message: "This time slot overlaps with another slot",
      });
    }

    const updatedSlot = await slotsCollection.findOneAndUpdate(
      {
        _id: new ObjectId(id),
        doctorId,
        status: "Available",
      },
      {
        $set: {
          date,
          startTime,
          endTime,
          fee,
          mode,
          updatedAt: new Date(),
        },
      },
      {
        returnDocument: "after",
      },
    );

    if (!updatedSlot) {
      return res.status(409).json({
        success: false,
        message: "Slot could not be updated",
      });
    }

    res.status(200).json({
      success: true,
      message: "Slot updated successfully",
      data: updatedSlot,
    });
  } catch (error) {
    console.error("Update slot error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to update slot",
    });
  }
});

// ======================================
// DELETE SLOT
// DELETE /api/slots/:id
// ======================================

app.delete("/api/slots/:id", verifyDoctor, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid slot ID",
      });
    }

    const doctorId = req.doctor.doctorId;

    const slot = await slotsCollection.findOne({
      _id: new ObjectId(id),
      doctorId,
    });

    if (!slot) {
      return res.status(404).json({
        success: false,
        message: "Slot not found",
      });
    }

    if (slot.status === "Booked") {
      return res.status(400).json({
        success: false,
        message: "Booked slots cannot be deleted",
      });
    }

    const result = await slotsCollection.findOneAndDelete({
      _id: new ObjectId(id),
      doctorId,
      status: "Available",
    });

    if (!result) {
      return res.status(409).json({
        success: false,
        message: "Slot could not be deleted",
      });
    }

    res.status(200).json({
      success: true,
      message: "Slot deleted successfully",
      data: null,
    });
  } catch (error) {
    console.error("Delete slot error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to delete slot",
    });
  }
});

// ======================================
// Patient Dashboard
// ======================================
//
// Collections used by the patient dashboard:
//
// `appointments`
// {
//   patientId, patientName?, patientEmail?,
//   doctorId, doctorName, doctorImage?, department?, clinicName?,
//   date: "YYYY-MM-DD", startTime: "HH:mm", endTime: "HH:mm",
//   mode: "Online" | "In-Person", fee: Number, currency?,
//   status: "Pending" | "Confirmed" | "Completed" | "Cancelled",
//   slotId?: ObjectId, paymentStatus?,
//   createdAt, updatedAt, cancelledAt?
// }
//
// `transactions`
// {
//   transactionId, patientId, patientName?,
//   doctorId?, doctorName?, appointmentId?,
//   amount: Number, currency?, paymentMethod?,
//   paymentStatus: "success" | "pending" | "failed" | "refunded",
//   paidAt? | paymentDate? | createdAt
// }
//
// Doctor profile details (image, department, clinic) are joined from `user`
// whenever an appointment/transaction does not embed them, and IDs are matched
// as either ObjectId or string because Better Auth stores user ids as ObjectIds
// while related documents may store their string form.

const isObjectIdString = (value) =>
  typeof value === "string" && /^[a-fA-F0-9]{24}$/.test(value);

const toObjectId = (value) => {
  const raw = value === null || value === undefined ? "" : String(value);

  return isObjectIdString(raw) ? new ObjectId(raw) : null;
};

/** Matches a document field stored as either an ObjectId or its hex string. */
const objectIdVariants = (value) => {
  if (value === null || value === undefined) return [];

  const raw = String(value);
  const variants = new Set([raw]);
  const objectId = toObjectId(raw);

  if (objectId) {
    variants.add(objectId);
    variants.add(objectId.toHexString());
  }

  return [...variants];
};

const mapKey = (value) =>
  value === null || value === undefined
    ? ""
    : String(value).trim().toLowerCase();

const toNumber = (value, fallback = 0) => {
  const number = Number(value);

  return Number.isFinite(number) ? number : fallback;
};

const toDateOnlyString = (value) => {
  if (!value) return "";

  if (value instanceof Date) {
    return Number.isNaN(value.getTime())
      ? ""
      : value.toISOString().slice(0, 10);
  }

  const raw = String(value).trim();
  const datePrefix = raw.match(/^(\d{4}-\d{2}-\d{2})/);

  if (datePrefix) return datePrefix[1];

  const parsed = new Date(raw);

  return Number.isNaN(parsed.getTime())
    ? raw
    : parsed.toISOString().slice(0, 10);
};

const toIsoString = (value) => {
  if (!value) return null;

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }

  const parsed = new Date(value);

  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toISOString();
};

const APPOINTMENT_STATUS_VALUES = [
  "pending",
  "confirmed",
  "completed",
  "cancelled",
];

const normalizeAppointmentStatus = (value) => {
  const status = String(value ?? "")
    .trim()
    .toLowerCase();

  if (status === "canceled") return "cancelled";
  if (status === "complete") return "completed";
  if (status === "confirm") return "confirmed";

  return APPOINTMENT_STATUS_VALUES.includes(status) ? status : "pending";
};

const isPendingAppointmentStatus = (value) =>
  String(value ?? "")
    .trim()
    .toLowerCase() === "pending";

const normalizeConsultationMode = (value) => {
  const mode = String(value ?? "")
    .trim()
    .toLowerCase();

  if (["online", "video", "virtual", "telemedicine", "remote"].includes(mode)) {
    return "Online";
  }

  if (
    [
      "in-person",
      "in person",
      "inperson",
      "offline",
      "physical",
      "clinic",
      "onsite",
      "on-site",
    ].includes(mode)
  ) {
    return "In-Person";
  }

  return value ? String(value) : "In-Person";
};

const PAYMENT_SUCCESS_VALUES = [
  "paid",
  "success",
  "successful",
  "completed",
  "complete",
  "captured",
  "settled",
];
const PAYMENT_PENDING_VALUES = [
  "pending",
  "processing",
  "initiated",
  "unpaid",
  "awaiting",
  "in_progress",
  "created",
];
const PAYMENT_FAILED_VALUES = [
  "failed",
  "failure",
  "declined",
  "cancelled",
  "canceled",
  "expired",
  "error",
];

const normalizePaymentStatus = (value) => {
  const status = String(value ?? "")
    .trim()
    .toLowerCase();

  if (PAYMENT_SUCCESS_VALUES.includes(status)) return "success";
  if (PAYMENT_PENDING_VALUES.includes(status)) return "pending";
  if (PAYMENT_FAILED_VALUES.includes(status)) return "failed";
  if (status === "refunded" || status === "refund") return "refunded";

  return status || "pending";
};

// ======================================
// Patient Authentication & Ownership
// ======================================

const findUserByEmail = async (email) => {
  if (!email) return null;

  const exact = await userCollection.findOne({ email });

  if (exact) return exact;

  // Legacy/seeded accounts may have a differently-cased email.
  const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  return userCollection.findOne({
    email: { $regex: `^${escaped}$`, $options: "i" },
  });
};

const verifyPatient = async (req, res, next) => {
  try {
    // The patient workspace sends `Authorization: Bearer <Better Auth JWT>`.
    // The token is verified against the shared JWKS, then the role is read
    // from the database so a caller can only act as a real patient account.
    const authorization = req.headers.authorization || "";
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);

    if (!bearerMatch) {
      return res.status(401).json({
        success: false,
        message: "Authentication required. Please sign in again.",
      });
    }

    const tokenPayload = await verifyAuthToken(bearerMatch[1].trim());

    if (!tokenPayload) {
      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please sign in again.",
      });
    }

    const tokenUserId = String(tokenPayload?.sub ?? "");
    const tokenEmail = normalizeEmail(tokenPayload?.email);

    let patient = null;

    if (isObjectIdString(tokenUserId)) {
      // `user._id` is an ObjectId for Better Auth accounts, but older/seeded
      // accounts store it as a plain string — match either form.
      patient = await userCollection.findOne({
        _id: { $in: objectIdVariants(tokenUserId) },
      });
    }

    if (!patient && tokenEmail) {
      patient = await findUserByEmail(tokenEmail);
    }

    if (!patient) {
      return res.status(401).json({
        success: false,
        message: "Account not found. Please sign in again.",
      });
    }

    if (
      String(patient.role || "")
        .trim()
        .toLowerCase() !== "patient"
    ) {
      return res.status(403).json({
        success: false,
        message: "Only patients can access the patient dashboard.",
      });
    }

    req.patient = {
      patientId: patient._id,
      name: patient.name || "Patient",
      email: patient.email || tokenEmail,
    };

    next();
  } catch (error) {
    console.error("Patient verification error:", error);

    res.status(500).json({
      success: false,
      message: "Patient verification failed",
    });
  }
};

/**
 * Validates the `:patientId` route param and confirms it belongs to the
 * authenticated patient. Sends the error response itself and returns null
 * when the request must stop.
 */
const requireOwnPatientId = (req, res) => {
  const { patientId } = req.params;

  if (!isObjectIdString(patientId)) {
    res.status(400).json({
      success: false,
      message: "Invalid patient ID",
    });
    return null;
  }

  if (mapKey(patientId) !== mapKey(req.patient.patientId)) {
    res.status(403).json({
      success: false,
      message: "You can only access your own records",
    });
    return null;
  }

  return new ObjectId(patientId);
};

const isOwnedByPatient = (patientId, ownerId) => {
  if (ownerId === null || ownerId === undefined) return false;

  const ownerKey = mapKey(ownerId);

  return objectIdVariants(patientId).some(
    (variant) => mapKey(variant) === ownerKey,
  );
};

// ======================================
// Patient Data Serializers
// ======================================

const buildDoctorMap = async (doctorIds) => {
  const uniqueIds = [
    ...new Set(
      doctorIds.filter(isObjectIdString).map((id) => id.toLowerCase()),
    ),
  ];

  if (!uniqueIds.length) return new Map();

  const doctors = await userCollection
    .find({ _id: { $in: uniqueIds.flatMap((id) => objectIdVariants(id)) } })
    .project({
      name: 1,
      image: 1,
      department: 1,
      specialtyTitle: 1,
      clinic: 1,
      role: 1,
    })
    .toArray();

  return new Map(doctors.map((doctor) => [mapKey(doctor._id), doctor]));
};

const buildSlotMap = async (slotIds) => {
  const uniqueIds = [
    ...new Set(slotIds.filter(isObjectIdString).map((id) => id.toLowerCase())),
  ];

  if (!uniqueIds.length) return new Map();

  const slots = await slotsCollection
    .find({ _id: { $in: uniqueIds.flatMap((id) => objectIdVariants(id)) } })
    .toArray();

  return new Map(slots.map((slot) => [mapKey(slot._id), slot]));
};

const getAppointmentSlotId = (appointment) =>
  appointment.slotId ?? appointment.slot ?? appointment.reservedSlotId ?? null;

const serializeAppointment = (doc, doctorMap, slotMap, reviewedKeys = null) => {
  const slotIdValue = getAppointmentSlotId(doc);
  const slot = slotMap.get(mapKey(slotIdValue));
  const doctorIdValue = doc.doctorId ?? slot?.doctorId ?? "";
  const doctorId = doctorIdValue ? String(doctorIdValue) : "";
  const doctor = doctorMap.get(mapKey(doctorId));
  const status = normalizeAppointmentStatus(doc.status);

  return {
    id: String(doc._id),
    patientId:
      doc.patientId !== null && doc.patientId !== undefined
        ? String(doc.patientId)
        : "",
    patientName: doc.patientName || "",
    doctorId,
    doctorName: doc.doctorName || doctor?.name || slot?.doctorName || "Doctor",
    doctorImage: doc.doctorImage || doctor?.image || null,
    department:
      doc.department ||
      doc.specialization ||
      doc.specialty ||
      doctor?.department ||
      doctor?.specialtyTitle ||
      "",
    clinicName:
      doc.clinicName || doc.clinic || slot?.clinicId || doctor?.clinic || "",
    date: toDateOnlyString(doc.date ?? doc.appointmentDate),
    startTime: doc.startTime || slot?.startTime || "",
    endTime: doc.endTime || slot?.endTime || "",
    mode: normalizeConsultationMode(
      doc.mode ?? doc.consultationMode ?? slot?.mode,
    ),
    fee: toNumber(doc.fee ?? doc.consultationFee ?? slot?.fee, 0),
    currency: String(doc.currency || "BDT").toUpperCase(),
    status,
    slotId:
      slotIdValue !== null && slotIdValue !== undefined && slotIdValue !== ""
        ? String(slotIdValue)
        : null,
    paymentStatus: doc.paymentStatus
      ? normalizePaymentStatus(doc.paymentStatus)
      : null,
    /** From the `reviews` collection, not from client state. */
    hasReviewed: reviewedKeys
      ? reviewedKeys.has(mapKey(doc._id))
      : false,
    createdAt: toIsoString(doc.createdAt),
    updatedAt: toIsoString(doc.updatedAt),
    cancelledAt: toIsoString(doc.cancelledAt),
  };
};

const enrichAppointments = async (docs) => {
  if (!docs.length) return [];

  const slotIds = docs
    .map((doc) => getAppointmentSlotId(doc))
    .filter(
      (slotId) => slotId !== null && slotId !== undefined && slotId !== "",
    )
    .map(String);

  const slotMap = await buildSlotMap(slotIds);
  const doctorIds = new Set();

  for (const doc of docs) {
    if (doc.doctorId) doctorIds.add(String(doc.doctorId));

    const slot = slotMap.get(mapKey(getAppointmentSlotId(doc)));

    if (slot?.doctorId) doctorIds.add(String(slot.doctorId));
  }

  const doctorMap = await buildDoctorMap([...doctorIds]);

  // One query for the whole page: `hasReviewed` comes straight from MongoDB so
  // the patient's Write Review button is driven by the stored review record,
  // never by optimistic front-end state.
  const reviewedKeys = new Set(
    (
      await reviewsCollection
        .find({
          appointmentId: { $in: docs.flatMap((doc) => objectIdVariants(doc._id)) },
        })
        .project({ appointmentId: 1 })
        .toArray()
    ).map((doc) => mapKey(doc.appointmentId)),
  );

  return docs.map((doc) =>
    serializeAppointment(doc, doctorMap, slotMap, reviewedKeys),
  );
};

const APPOINTMENT_UPCOMING_STATUSES = new Set(["pending", "confirmed"]);

const compareAppointmentChronology = (a, b) => {
  const dateA = `${a.date || "9999-99-99"}T${a.startTime || "00:00"}`;
  const dateB = `${b.date || "9999-99-99"}T${b.startTime || "00:00"}`;

  return dateA.localeCompare(dateB);
};

/** Upcoming visits first (soonest first), then past/cancelled (latest first). */
const sortAppointmentsForDisplay = (appointments) =>
  [...appointments].sort((a, b) => {
    const aUpcoming = APPOINTMENT_UPCOMING_STATUSES.has(a.status);
    const bUpcoming = APPOINTMENT_UPCOMING_STATUSES.has(b.status);

    if (aUpcoming !== bUpcoming) return aUpcoming ? -1 : 1;

    return aUpcoming
      ? compareAppointmentChronology(a, b)
      : compareAppointmentChronology(b, a);
  });

/**
 * Dashboard counts. "Upcoming" covers pending and confirmed appointments,
 * matching the Upcoming filter tab in My Appointments.
 */
const computeAppointmentStats = (appointments) => {
  const stats = {
    total: appointments.length,
    upcoming: 0,
    completed: 0,
    cancelled: 0,
    pending: 0,
    confirmed: 0,
  };

  for (const appointment of appointments) {
    switch (appointment.status) {
      case "pending":
        stats.pending += 1;
        stats.upcoming += 1;
        break;
      case "confirmed":
        stats.confirmed += 1;
        stats.upcoming += 1;
        break;
      case "completed":
        stats.completed += 1;
        break;
      case "cancelled":
        stats.cancelled += 1;
        break;
      default:
        break;
    }
  }

  return stats;
};

const serializeTransaction = (doc, context) => {
  const appointment = context.appointmentMap.get(mapKey(doc.appointmentId));
  const doctorIdValue = doc.doctorId ?? appointment?.doctorId ?? "";
  const doctorId = doctorIdValue ? String(doctorIdValue) : "";
  const doctor = context.doctorMap.get(mapKey(doctorId));
  const paymentStatus = normalizePaymentStatus(
    doc.paymentStatus ?? doc.status ?? doc.transactionStatus,
  );
  const paymentDate =
    doc.paidAt ??
    doc.paymentDate ??
    doc.transactionDate ??
    doc.createdAt ??
    doc.updatedAt ??
    null;

  return {
    id: String(doc._id),
    transactionId: String(
      doc.transactionId ||
        doc.tranId ||
        doc.transactionID ||
        doc.txId ||
        doc._id,
    ),
    appointmentId:
      doc.appointmentId !== null && doc.appointmentId !== undefined
        ? String(doc.appointmentId)
        : null,
    doctorId,
    doctorName:
      doc.doctorName || doctor?.name || appointment?.doctorName || "Doctor",
    patientName: doc.patientName || context.patientName || "",
    amount: toNumber(doc.amount ?? doc.fee ?? doc.total ?? appointment?.fee, 0),
    currency: String(doc.currency || "BDT").toUpperCase(),
    paymentMethod:
      doc.paymentMethod ||
      doc.method ||
      doc.gateway ||
      doc.provider ||
      "Not specified",
    paymentStatus,
    paymentDate: toIsoString(paymentDate),
    createdAt: toIsoString(doc.createdAt),
    canDownloadReceipt: paymentStatus === "success",
  };
};

/**
 * Loads the appointment and doctor documents a batch of transactions refers
 * to. Shared by the patient payment history and the admin transaction audit.
 */
const buildTransactionContext = async (docs) => {
  const appointmentVariants = [
    ...new Map(
      docs
        .filter(
          (doc) =>
            doc.appointmentId !== null &&
            doc.appointmentId !== undefined &&
            doc.appointmentId !== "",
        )
        .flatMap((doc) => objectIdVariants(doc.appointmentId))
        .map((variant) => [mapKey(variant), variant]),
    ).values(),
  ];

  const appointmentDocs = appointmentVariants.length
    ? await appointmentsCollection
        .find({ _id: { $in: appointmentVariants } })
        .toArray()
    : [];
  const appointmentMap = new Map(
    appointmentDocs.map((appointment) => [
      mapKey(appointment._id),
      appointment,
    ]),
  );

  const doctorIds = new Set();

  for (const doc of docs) {
    if (doc.doctorId) doctorIds.add(String(doc.doctorId));

    const appointment = appointmentMap.get(mapKey(doc.appointmentId));

    if (appointment?.doctorId) doctorIds.add(String(appointment.doctorId));
  }

  const doctorMap = await buildDoctorMap([...doctorIds]);

  return { appointmentMap, doctorMap };
};

const enrichTransactions = async (docs, patientName) => {
  if (!docs.length) return [];

  const context = await buildTransactionContext(docs);
  context.patientName = patientName;

  return docs.map((doc) => serializeTransaction(doc, context));
};

// ======================================
// Reserved Slot Release
// ======================================

/**
 * Frees the consultation slot held by a cancelled appointment. Mirrors the
 * slot lifecycle used by the booking flow ("Booked" -> "Available") and never
 * touches a slot that has already been released or re-booked by someone else.
 */
const releaseReservedSlot = async (slotIdValue, appointmentId) => {
  const slotObjectId = toObjectId(slotIdValue);

  if (!slotObjectId) return false;

  try {
    const slotVariants = objectIdVariants(slotIdValue);
    const slot = await slotsCollection.findOne({ _id: { $in: slotVariants } });

    if (!slot) return false;

    if (
      String(slot.status || "")
        .trim()
        .toLowerCase() !== "booked"
    ) {
      return false;
    }

    const linkedAppointmentId =
      slot.appointmentId ?? slot.bookedAppointmentId ?? null;

    if (
      linkedAppointmentId !== null &&
      linkedAppointmentId !== undefined &&
      mapKey(linkedAppointmentId) !== mapKey(appointmentId)
    ) {
      return false;
    }

    // Re-check ownership atomically: if another appointment claimed the slot
    // between the read above and this write, its reservation must survive.
    const result = await slotsCollection.updateOne(
      {
        _id: { $in: slotVariants },
        status: { $regex: /^\s*booked\s*$/i },
        $or: [
          { appointmentId: { $in: objectIdVariants(appointmentId) } },
          { appointmentId: { $exists: false } },
          { appointmentId: null },
        ],
      },
      {
        $set: { status: "Available", updatedAt: new Date() },
        $unset: { bookedBy: "", bookedAt: "", appointmentId: "" },
      },
    );

    return result.modifiedCount > 0;
  } catch (error) {
    console.error("Release reserved slot error:", error);
    return false;
  }
};

// ======================================
// GET PATIENT APPOINTMENTS
// GET /api/appointments/patient/:patientId
// ======================================

const getPatientAppointments = async (req, res) => {
  try {
    const patientObjectId = requireOwnPatientId(req, res);

    if (!patientObjectId) return;

    const docs = await appointmentsCollection
      .find({ patientId: { $in: objectIdVariants(patientObjectId) } })
      .sort({ createdAt: -1, date: -1 })
      .toArray();

    const appointments = sortAppointmentsForDisplay(
      await enrichAppointments(docs),
    );

    res.status(200).json({
      success: true,
      message: "Appointments retrieved successfully",
      data: {
        appointments,
        total: appointments.length,
        stats: computeAppointmentStats(appointments),
      },
    });
  } catch (error) {
    console.error("Get patient appointments error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve appointments",
    });
  }
};

app.get(
  ["/api/appointments/patient/:patientId", "/appointments/patient/:patientId"],
  verifyPatient,
  getPatientAppointments,
);

// ======================================
// CANCEL APPOINTMENT
// PATCH /api/appointments/:id/cancel
// ======================================

const cancelPatientAppointment = async (req, res) => {
  try {
    const { id } = req.params;

    if (!isObjectIdString(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid appointment ID",
      });
    }

    const appointmentId = new ObjectId(id);
    const appointment = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(appointmentId) },
    });

    if (!appointment) {
      return res.status(404).json({
        success: false,
        message: "Appointment not found",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, appointment.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only cancel your own appointments",
      });
    }

    if (!isPendingAppointmentStatus(appointment.status)) {
      const currentStatus = normalizeAppointmentStatus(appointment.status);

      return res.status(409).json({
        success: false,
        message: `Only pending appointments can be cancelled. This appointment is already ${currentStatus}.`,
      });
    }

    // A verified Stripe payment may have settled the transaction while the
    // appointment flag is still catching up: never cancel a paid booking.
    const paidTransaction = await transactionsCollection.findOne({
      appointmentId: { $in: objectIdVariants(appointment._id) },
      paymentStatus: { $in: PAID_TRANSACTION_STATUSES },
    });

    if (paidTransaction) {
      return res.status(409).json({
        success: false,
        message:
          "This appointment has already been paid and cannot be cancelled.",
      });
    }

    const now = new Date();

    // The status + owner filters make the update atomic, so two concurrent
    // cancel requests can never both succeed.
    const updated = await appointmentsCollection.findOneAndUpdate(
      {
        _id: { $in: objectIdVariants(appointmentId) },
        patientId: { $in: objectIdVariants(req.patient.patientId) },
        status: { $regex: /^\s*pending\s*$/i },
      },
      {
        $set: {
          status: "Cancelled",
          bookingStatus: "Cancelled",
          bookingActive: false,
          cancelledAt: now,
          cancelledBy: req.patient.patientId,
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    if (!updated) {
      return res.status(409).json({
        success: false,
        message:
          "This appointment is no longer pending and could not be cancelled.",
      });
    }

    // Close any unfinished payment attempts so the cancelled appointment can
    // never be paid afterwards. Paid records are excluded by the filter, so a
    // verified payment is never overwritten.
    const openAttempts = await transactionsCollection
      .find({
        appointmentId: { $in: objectIdVariants(updated._id) },
        paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
        stripeSessionId: { $type: "string", $ne: "" },
      })
      .project({ _id: 1, stripeSessionId: 1 })
      .toArray();

    if (stripeClient && openAttempts.length) {
      await Promise.all(
        openAttempts.map(async (attempt) => {
          try {
            const session = await stripeClient.checkout.sessions.retrieve(
              attempt.stripeSessionId,
            );

            if (session?.status === "open") {
              await stripeClient.checkout.sessions.expire(
                attempt.stripeSessionId,
              );
            }
          } catch (error) {
            // Completed/expired sessions cannot be expired; the webhook stays
            // the source of truth for those.
            console.warn(
              "Could not expire Stripe Checkout Session:",
              attempt.stripeSessionId,
              error?.message || error,
            );
          }
        }),
      );
    }

    await transactionsCollection.updateMany(
      {
        appointmentId: { $in: objectIdVariants(updated._id) },
        paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
      },
      {
        $set: {
          paymentStatus: "cancelled",
          cancelledAt: now,
          updatedAt: now,
        },
      },
    );

    const slotReleased = await releaseReservedSlot(
      getAppointmentSlotId(updated),
      updated._id,
    );

    const [serializedAppointment] = await enrichAppointments([updated]);

    res.status(200).json({
      success: true,
      message: slotReleased
        ? "Appointment cancelled successfully and the reserved slot has been released"
        : "Appointment cancelled successfully",
      data: {
        appointment: serializedAppointment,
        slotReleased,
      },
    });
  } catch (error) {
    console.error("Cancel appointment error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to cancel appointment",
    });
  }
};

app.patch(
  ["/api/appointments/:id/cancel", "/appointments/:id/cancel"],
  verifyPatient,
  cancelPatientAppointment,
);

// ======================================
// GET PATIENT PAYMENT HISTORY
// GET /api/payments/patient/:patientId
// ======================================

const getPatientPayments = async (req, res) => {
  try {
    const patientObjectId = requireOwnPatientId(req, res);

    if (!patientObjectId) return;

    const ownerVariants = objectIdVariants(patientObjectId);
    const docs = await transactionsCollection
      .find({
        $or: [
          { patientId: { $in: ownerVariants } },
          { userId: { $in: ownerVariants } },
        ],
      })
      .sort({ createdAt: -1 })
      .toArray();

    const transactions = await enrichTransactions(docs, req.patient.name);

    transactions.sort((a, b) => {
      const timeA = new Date(a.paymentDate || a.createdAt || 0).getTime() || 0;
      const timeB = new Date(b.paymentDate || b.createdAt || 0).getTime() || 0;

      return timeB - timeA;
    });

    res.status(200).json({
      success: true,
      message: "Payment history retrieved successfully",
      data: {
        transactions,
        total: transactions.length,
      },
    });
  } catch (error) {
    console.error("Get patient payments error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve payment history",
    });
  }
};

app.get(
  ["/api/payments/patient/:patientId", "/payments/patient/:patientId"],
  verifyPatient,
  getPatientPayments,
);

// ======================================
// DOWNLOAD PAYMENT RECEIPT (PDF)
// GET /api/payments/:id/receipt
// ======================================

const formatReceiptAmount = (amount, currency) => {
  const value = toNumber(amount, 0).toLocaleString("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });

  return `${String(currency || "BDT").toUpperCase()} ${value}`;
};

const formatReceiptDate = (value) => {
  if (!value) return "N/A";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return String(value);

  return date.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "Asia/Dhaka",
  });
};

const writeReceiptPdf = (doc, transaction, patient) => {
  const margin = 50;
  const pageWidth = doc.page.width;
  const contentWidth = pageWidth - margin * 2;

  // Header band
  doc.rect(0, 0, pageWidth, 112).fill("#0f766e");
  doc
    .fillColor("#ffffff")
    .font("Helvetica-Bold")
    .fontSize(24)
    .text("CareSync", margin, 34);
  doc
    .font("Helvetica")
    .fontSize(11)
    .fillColor("#ccfbf1")
    .text("Payment Receipt", margin, 68);
  doc
    .fontSize(9)
    .fillColor("#ccfbf1")
    .text("CareSync Health Technologies", margin, 44, {
      width: contentWidth,
      align: "right",
    });
  doc
    .fillColor("#ccfbf1")
    .text(formatReceiptDate(new Date().toISOString()), margin, 62, {
      width: contentWidth,
      align: "right",
    });

  let y = 148;

  doc
    .fillColor("#0f172a")
    .font("Helvetica-Bold")
    .fontSize(18)
    .text("Payment Receipt", margin, y);
  y += 24;
  doc
    .font("Helvetica")
    .fontSize(10)
    .fillColor("#64748b")
    .text(
      "Thank you for choosing CareSync for your healthcare needs.",
      margin,
      y,
      { width: contentWidth },
    );
  y += 30;

  const rows = [
    ["Transaction ID", transaction.transactionId],
    ["Patient Name", transaction.patientName || patient.name || "Patient"],
    ["Doctor Name", transaction.doctorName || "Doctor"],
    ["Payment Date", formatReceiptDate(transaction.paymentDate)],
    ["Payment Method", transaction.paymentMethod || "Not specified"],
    ["Payment Status", "Success"],
  ];

  const labelWidth = 150;
  const valueWidth = contentWidth - 32 - labelWidth;

  doc.font("Helvetica-Bold").fontSize(10);
  const rowHeights = rows.map(([, value]) =>
    Math.max(38, doc.heightOfString(String(value), { width: valueWidth }) + 22),
  );
  const boxHeight = rowHeights.reduce((total, height) => total + height, 0);

  doc
    .roundedRect(margin, y, contentWidth, boxHeight, 8)
    .fillAndStroke("#f8fafc", "#e2e8f0");

  let rowY = y;

  rows.forEach(([label, value], index) => {
    const rowHeight = rowHeights[index];

    doc
      .font("Helvetica")
      .fontSize(10)
      .fillColor("#64748b")
      .text(label, margin + 16, rowY + 13, {
        width: labelWidth,
        lineBreak: false,
        ellipsis: true,
      });
    doc
      .font("Helvetica-Bold")
      .fontSize(10)
      .fillColor("#0f172a")
      .text(String(value), margin + 16 + labelWidth, rowY + 13, {
        width: valueWidth,
        align: "right",
      });

    if (index < rows.length - 1) {
      doc
        .moveTo(margin + 16, rowY + rowHeight)
        .lineTo(margin + contentWidth - 16, rowY + rowHeight)
        .lineWidth(0.5)
        .strokeColor("#e2e8f0")
        .stroke();
    }

    rowY += rowHeight;
  });

  y += boxHeight + 24;

  // Amount summary
  doc
    .roundedRect(margin, y, contentWidth, 84, 8)
    .fillAndStroke("#ecfdf5", "#a7f3d0");
  doc
    .font("Helvetica")
    .fontSize(11)
    .fillColor("#047857")
    .text("Amount Paid", margin + 18, y + 20, { lineBreak: false });
  doc
    .font("Helvetica")
    .fontSize(9)
    .fillColor("#64748b")
    .text("Inclusive of all charges", margin + 18, y + 40, {
      lineBreak: false,
    });
  doc
    .font("Helvetica-Bold")
    .fontSize(22)
    .fillColor("#065f46")
    .text(
      formatReceiptAmount(transaction.amount, transaction.currency),
      margin + 18,
      y + 30,
      {
        width: contentWidth - 36,
        align: "right",
      },
    );
  y += 84 + 28;

  // Footer
  doc
    .font("Helvetica")
    .fontSize(9)
    .fillColor("#64748b")
    .text(
      "This is a computer-generated receipt and does not require a signature. Keep it for your records.",
      margin,
      y,
      { width: contentWidth, align: "center" },
    );
  doc
    .fontSize(8)
    .fillColor("#94a3b8")
    .text(
      "CareSync Health Technologies | support@caresync.health",
      margin,
      doc.y + 8,
      { width: contentWidth, align: "center" },
    );
};

const downloadPaymentReceipt = async (req, res) => {
  try {
    const { id } = req.params;

    if (!isObjectIdString(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid transaction ID",
      });
    }

    const transaction = await transactionsCollection.findOne({
      _id: { $in: objectIdVariants(id) },
    });

    if (!transaction) {
      return res.status(404).json({
        success: false,
        message: "Transaction not found",
      });
    }

    if (
      !isOwnedByPatient(
        req.patient.patientId,
        transaction.patientId ?? transaction.userId,
      )
    ) {
      return res.status(403).json({
        success: false,
        message: "You can only download receipts for your own payments",
      });
    }

    const [serializedTransaction] = await enrichTransactions(
      [transaction],
      req.patient.name,
    );

    if (
      !serializedTransaction ||
      serializedTransaction.paymentStatus !== "success"
    ) {
      return res.status(400).json({
        success: false,
        message: "Receipts are only available for successful payments",
      });
    }

    const safeTransactionId = String(
      serializedTransaction.transactionId,
    ).replace(/[^a-zA-Z0-9_-]/g, "_");
    const filename = `CareSync-Receipt-${safeTransactionId}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Cache-Control", "no-store");

    const doc = new PDFDocument({
      size: "A4",
      margin: 50,
      info: {
        Title: `CareSync Payment Receipt - ${serializedTransaction.transactionId}`,
        Author: "CareSync",
      },
    });

    doc.on("error", (error) => {
      console.error("Receipt PDF stream error:", error);

      if (!res.headersSent) {
        res.status(500).json({
          success: false,
          message: "Failed to generate receipt",
        });
      } else {
        res.end();
      }
    });

    doc.pipe(res);
    writeReceiptPdf(doc, serializedTransaction, req.patient);
    doc.end();
  } catch (error) {
    console.error("Download receipt error:", error);

    if (!res.headersSent) {
      res.status(500).json({
        success: false,
        message: "Failed to generate receipt",
      });
    } else {
      res.end();
    }
  }
};

app.get(
  ["/api/payments/:id/receipt", "/payments/:id/receipt"],
  verifyPatient,
  downloadPaymentReceipt,
);

// ======================================
// GET PATIENT DASHBOARD STATS
// GET /api/dashboard/patient/:patientId/stats
// ======================================

const getPatientDashboardStats = async (req, res) => {
  try {
    const patientObjectId = requireOwnPatientId(req, res);

    if (!patientObjectId) return;

    const docs = await appointmentsCollection
      .find({ patientId: { $in: objectIdVariants(patientObjectId) } })
      .toArray();

    const appointments = await enrichAppointments(docs);
    const stats = computeAppointmentStats(appointments);

    const recentAppointments = [...appointments]
      .sort((a, b) => {
        const timeA =
          new Date(a.createdAt || a.updatedAt || a.date || 0).getTime() || 0;
        const timeB =
          new Date(b.createdAt || b.updatedAt || b.date || 0).getTime() || 0;

        return timeB - timeA;
      })
      .slice(0, 5);

    res.status(200).json({
      success: true,
      message: "Patient dashboard statistics retrieved successfully",
      data: {
        stats,
        recentAppointments,
      },
    });
  } catch (error) {
    console.error("Get patient dashboard stats error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve dashboard statistics",
    });
  }
};

app.get(
  [
    "/api/dashboard/patient/:patientId/stats",
    "/dashboard/patient/:patientId/stats",
  ],
  verifyPatient,
  getPatientDashboardStats,
);

// ======================================
// CONSULTATION BOOKING FLOW
// ======================================
//
// Booking lifecycle:
//   POST /api/bookings              (patient only)  reserves a real slot and
//                                   creates an appointment Pending/Unpaid.
//   GET  /api/bookings/:bookingId   (owning patient) payment page summary.
//   GET  /api/doctor/bookings       (doctor only)   own booking requests.
//   GET  /api/doctor/bookings/:id   (doctor only)   single own request.
//   POST /api/payments/verify       placeholder for a future payment gateway.
//
// A booking document follows the existing `appointments` conventions (`date`,
// `mode`, `fee`, `status`, `slotId`, `paymentStatus`) and adds the booking
// specifics (`bookingStatus`, `bookingActive`, contact/symptom fields).

const formatBookingStatusLabel = (value) => {
  const status = normalizeAppointmentStatus(value);

  return status.charAt(0).toUpperCase() + status.slice(1);
};

/** Keeps the real payment state explicit ("Unpaid"/"Paid"/"Cancelled"/...) for the UI. */
const formatBookingPaymentStatus = (value) => {
  const raw = String(value ?? "").trim();
  const lower = raw.toLowerCase();

  if (!lower || lower === "unpaid") return "Unpaid";
  if (PAYMENT_SUCCESS_VALUES.includes(lower)) return "Paid";
  if (lower === "cancelled" || lower === "canceled") return "Cancelled";
  if (lower === "expired") return "Expired";
  if (
    lower === "failed" ||
    lower === "failure" ||
    lower === "declined" ||
    lower === "error"
  ) {
    return "Failed";
  }
  if (PAYMENT_PENDING_VALUES.includes(lower) || lower === "pending")
    return "Pending";
  if (lower === "refunded" || lower === "refund") return "Refunded";

  return raw;
};

const serializeBooking = (doc, doctor = null) => {
  const doctorIdValue = doc.doctorId ?? doctor?._id ?? "";
  const paymentStatusRaw = String(
    doc.paymentStatus ?? doc.bookingPaymentStatus ?? "Unpaid",
  ).trim();

  return {
    id: String(doc._id),
    bookingId: String(doc._id),
    patientId:
      doc.patientId !== null && doc.patientId !== undefined
        ? String(doc.patientId)
        : "",
    patientName: doc.patientName || "Patient",
    patientEmail: doc.patientEmail || doc.email || "",
    doctorId: doctorIdValue ? String(doctorIdValue) : "",
    doctorName: doc.doctorName || doctor?.name || "Doctor",
    doctorImage: doc.doctorImage || doctor?.image || null,
    department:
      doc.department || doctor?.department || doctor?.specialtyTitle || "",
    clinicName: doc.clinicName || doc.clinic || doctor?.clinic || "",
    date: toDateOnlyString(doc.date ?? doc.appointmentDate),
    startTime: doc.startTime || "",
    endTime: doc.endTime || "",
    mode: normalizeConsultationMode(doc.mode ?? doc.consultationMode),
    fee: toNumber(doc.fee ?? doc.consultationFee, 0),
    currency: String(doc.currency || "BDT").toUpperCase(),
    contactPhone: doc.contactPhone || doc.phone || "",
    primarySymptoms: doc.primarySymptoms || doc.symptoms || "",
    medicalHistory: doc.medicalHistory || "",
    bookingStatus: formatBookingStatusLabel(
      doc.bookingStatus ?? doc.status ?? "Pending",
    ),
    paymentStatus: formatBookingPaymentStatus(paymentStatusRaw),
    status: normalizeAppointmentStatus(doc.status ?? doc.bookingStatus),
    slotId:
      doc.slotId !== null && doc.slotId !== undefined && doc.slotId !== ""
        ? String(doc.slotId)
        : null,
    createdAt: toIsoString(doc.createdAt),
    updatedAt: toIsoString(doc.updatedAt),
    cancelledAt: toIsoString(doc.cancelledAt),
  };
};

const isValidContactPhone = (phone) => {
  if (typeof phone !== "string") return false;

  const trimmed = phone.trim();

  if (!trimmed || trimmed.length > 25) return false;
  if (!/^\+?[0-9\s\-().]+$/.test(trimmed)) return false;

  const digits = trimmed.replace(/\D/g, "");

  return digits.length >= 7 && digits.length <= 15;
};

const releaseClaimedSlot = async (slotId, claimToken) => {
  if (!slotId || !claimToken) return false;

  try {
    const result = await slotsCollection.updateOne(
      { _id: slotId, bookingClaimId: claimToken },
      {
        $set: { status: "Available", updatedAt: new Date() },
        $unset: {
          bookedBy: "",
          bookedAt: "",
          appointmentId: "",
          bookingClaimId: "",
        },
      },
    );

    return result.modifiedCount > 0;
  } catch (error) {
    console.error("Release claimed slot error:", error);
    return false;
  }
};

// ======================================
// CREATE BOOKING
// POST /api/bookings
// ======================================

const createBooking = async (req, res) => {
  let claimedSlot = null;
  let claimToken = null;
  let insertedBookingId = null;
  let finalized = false;

  try {
    const doctorIdRaw = String(req.body?.doctorId ?? "").trim();
    const slotIdRaw = String(req.body?.slotId ?? "").trim();
    const contactPhone = String(req.body?.contactPhone ?? "")
      .trim()
      .replace(/\s+/g, " ");
    const primarySymptoms = String(req.body?.primarySymptoms ?? "").trim();
    const medicalHistoryRaw = req.body?.medicalHistory;
    const medicalHistory =
      typeof medicalHistoryRaw === "string" ? medicalHistoryRaw.trim() : "";

    if (!isObjectIdString(doctorIdRaw) || !isObjectIdString(slotIdRaw)) {
      return res.status(400).json({
        success: false,
        message: "A valid doctor and consultation slot are required",
      });
    }

    if (!contactPhone) {
      return res.status(400).json({
        success: false,
        message: "Contact phone is required",
      });
    }

    if (!isValidContactPhone(contactPhone)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid contact phone number",
      });
    }

    if (!primarySymptoms) {
      return res.status(400).json({
        success: false,
        message: "Primary symptoms / reason for visit is required",
      });
    }

    if (primarySymptoms.length > PUBLIC_BOOKING_FIELD_LIMIT) {
      return res.status(400).json({
        success: false,
        message: "Primary symptoms must be 1000 characters or fewer",
      });
    }

    if (
      medicalHistoryRaw !== undefined &&
      medicalHistoryRaw !== null &&
      typeof medicalHistoryRaw !== "string"
    ) {
      return res.status(400).json({
        success: false,
        message: "Relevant medical history must be text",
      });
    }

    if (medicalHistory.length > PUBLIC_BOOKING_FIELD_LIMIT) {
      return res.status(400).json({
        success: false,
        message: "Relevant medical history must be 1000 characters or fewer",
      });
    }

    const doctor = await userCollection.findOne({
      _id: { $in: objectIdVariants(doctorIdRaw) },
      role: { $regex: /^\s*doctor\s*$/i },
    });

    if (!doctor) {
      return res.status(404).json({
        success: false,
        message: "Doctor not found",
      });
    }

    if (
      String(doctor.accountStatus || "")
        .trim()
        .toLowerCase() === "suspended"
    ) {
      return res.status(403).json({
        success: false,
        message: "This doctor account is suspended and cannot accept bookings",
      });
    }

    if (!isDoctorApprovedForBooking(doctor)) {
      return res.status(409).json({
        success: false,
        message: "This specialist is not currently accepting bookings",
      });
    }

    const slot = await slotsCollection.findOne({
      _id: { $in: objectIdVariants(slotIdRaw) },
    });

    if (!slot) {
      return res.status(404).json({
        success: false,
        message: "The selected consultation slot no longer exists",
      });
    }

    if (!isOwnedByPatient(doctor._id, slot.doctorId)) {
      return res.status(400).json({
        success: false,
        message:
          "The selected consultation slot does not belong to this doctor",
      });
    }

    if (normalizeSlotStatus(slot.status) !== "available") {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot is no longer available. Please choose another slot.",
      });
    }

    if (isSlotExpired(slot)) {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot has already passed. Please choose another available slot.",
      });
    }

    const date = toDateOnlyString(slot.date);
    const startTime = String(slot.startTime || "").trim();
    const endTime = String(slot.endTime || "").trim();
    const mode = normalizeConsultationMode(slot.mode);
    const fee = toNumber(slot.fee, toNumber(doctor.consultationFee, NaN));

    if (
      !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
      !isValidTime(startTime) ||
      !isValidTime(endTime) ||
      startTime >= endTime
    ) {
      return res.status(409).json({
        success: false,
        message: "This consultation slot is invalid or no longer available",
      });
    }

    if (!["Online", "In-Person"].includes(mode)) {
      return res.status(409).json({
        success: false,
        message: "This consultation slot has an invalid consultation mode",
      });
    }

    if (!Number.isFinite(fee) || fee < 0) {
      return res.status(409).json({
        success: false,
        message: "This consultation slot has an invalid consultation fee",
      });
    }

    // Atomically claim the slot so two concurrent requests can never both
    // pass the availability check: only the request that flips the slot from
    // "Available" to "Booked" wins; every other caller gets 409.
    const now = new Date();
    claimToken = crypto.randomUUID();

    const claimed = await slotsCollection.findOneAndUpdate(
      {
        _id: slot._id,
        doctorId: { $in: objectIdVariants(doctor._id) },
        status: { $regex: /^\s*available\s*$/i },
      },
      {
        $set: {
          status: "Booked",
          bookedBy: req.patient.patientId,
          bookedAt: now,
          bookingClaimId: claimToken,
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    if (!claimed || claimed.bookingClaimId !== claimToken) {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot is no longer available. Please choose another slot.",
      });
    }

    claimedSlot = claimed;

    const bookingDoc = {
      patientId: req.patient.patientId,
      patientName: req.patient.name,
      patientEmail: req.patient.email,
      doctorId: doctor._id,
      doctorName: doctor.name || "Doctor",
      doctorImage: doctor.image || null,
      department: doctor.department || doctor.specialtyTitle || "",
      clinicName: slot.clinicId || doctor.clinic || "",
      date,
      startTime,
      endTime,
      mode,
      fee,
      currency: "BDT",
      slotId: slot._id,
      contactPhone,
      primarySymptoms,
      medicalHistory,
      status: "Pending",
      bookingStatus: "Pending",
      bookingActive: true,
      paymentStatus: "Unpaid",
      createdAt: now,
      updatedAt: now,
    };

    const insertResult = await appointmentsCollection.insertOne(bookingDoc);
    insertedBookingId = insertResult.insertedId;

    const linked = await slotsCollection.updateOne(
      {
        _id: claimed._id,
        bookingClaimId: claimToken,
        status: { $regex: /^\s*booked\s*$/i },
      },
      {
        $set: { appointmentId: insertedBookingId, updatedAt: new Date() },
        $unset: { bookingClaimId: "" },
      },
    );

    if (linked.modifiedCount === 0) {
      await appointmentsCollection
        .deleteOne({ _id: insertedBookingId })
        .catch((error) =>
          console.error("Rollback inserted booking error:", error),
        );
      insertedBookingId = null;
      await releaseClaimedSlot(claimed._id, claimToken);
      claimedSlot = null;

      return res.status(409).json({
        success: false,
        message:
          "This consultation slot is no longer available. Please choose another slot.",
      });
    }

    const serialized = serializeBooking(
      { ...bookingDoc, _id: insertedBookingId },
      doctor,
    );

    finalized = true;
    claimedSlot = null;
    insertedBookingId = null;

    return res.status(201).json({
      success: true,
      message:
        "Consultation slot secured. Your booking request is pending payment.",
      data: {
        bookingId: serialized.bookingId,
        booking: serialized,
      },
    });
  } catch (error) {
    if (!finalized) {
      if (insertedBookingId) {
        await appointmentsCollection
          .deleteOne({ _id: insertedBookingId })
          .catch((rollbackError) =>
            console.error("Rollback inserted booking error:", rollbackError),
          );
      }

      if (claimedSlot && claimToken) {
        await releaseClaimedSlot(claimedSlot._id, claimToken);
      }
    }

    if (error?.code === 11000) {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot has already been booked. Please choose another slot.",
      });
    }

    console.error("Create booking error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to create booking",
    });
  }
};

app.post(["/api/bookings", "/bookings"], verifyPatient, createBooking);

// ======================================
// GET BOOKING (payment page summary, owning patient only)
// GET /api/bookings/:bookingId
// ======================================

const getPatientBooking = async (req, res) => {
  try {
    const { bookingId } = req.params;

    if (!isObjectIdString(bookingId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID",
      });
    }

    const booking = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(bookingId) },
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking not found",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, booking.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only access your own bookings",
      });
    }

    const doctorMap = await buildDoctorMap(
      booking.doctorId ? [String(booking.doctorId)] : [],
    );
    const doctor = doctorMap.get(mapKey(booking.doctorId)) || null;

    res.status(200).json({
      success: true,
      message: "Booking retrieved successfully",
      data: {
        booking: serializeBooking(booking, doctor),
      },
    });
  } catch (error) {
    console.error("Get booking error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve booking",
    });
  }
};

app.get(
  ["/api/bookings/:bookingId", "/bookings/:bookingId"],
  verifyPatient,
  getPatientBooking,
);

// ======================================
// DOCTOR BOOKING REQUESTS (own bookings only)
// GET /api/doctor/bookings
// GET /api/doctor/bookings/:bookingId
// ======================================

const getDoctorBookings = async (req, res) => {
  try {
    const doctorId = req.doctor.doctorId;
    const docs = await appointmentsCollection
      .find({ doctorId: { $in: objectIdVariants(doctorId) } })
      .sort({ createdAt: -1, date: -1, startTime: -1 })
      .toArray();
    const doctorMap = await buildDoctorMap([String(doctorId)]);
    const doctor = doctorMap.get(mapKey(doctorId)) || null;
    const bookings = docs.map((doc) => serializeBooking(doc, doctor));
    const stats = {
      total: bookings.length,
      pending: 0,
      confirmed: 0,
      completed: 0,
      cancelled: 0,
      paid: 0,
      unpaid: 0,
    };

    for (const booking of bookings) {
      if (Object.hasOwn(stats, booking.status)) stats[booking.status] += 1;
      if (booking.paymentStatus === "Paid") stats.paid += 1;
      else if (booking.paymentStatus === "Unpaid") stats.unpaid += 1;
    }

    res.status(200).json({
      success: true,
      message: "Booking requests retrieved successfully",
      data: {
        bookings,
        total: bookings.length,
        stats,
      },
    });
  } catch (error) {
    console.error("Get doctor bookings error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve booking requests",
    });
  }
};

const getDoctorBookingById = async (req, res) => {
  try {
    const { bookingId } = req.params;

    if (!isObjectIdString(bookingId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID",
      });
    }

    const booking = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(bookingId) },
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking request not found",
      });
    }

    if (!isOwnedByPatient(req.doctor.doctorId, booking.doctorId)) {
      return res.status(403).json({
        success: false,
        message: "You can only access your own booking requests",
      });
    }

    const doctorMap = await buildDoctorMap(
      booking.doctorId ? [String(booking.doctorId)] : [],
    );
    const doctor = doctorMap.get(mapKey(booking.doctorId)) || null;

    res.status(200).json({
      success: true,
      message: "Booking request retrieved successfully",
      data: {
        booking: serializeBooking(booking, doctor),
      },
    });
  } catch (error) {
    console.error("Get doctor booking error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve booking request",
    });
  }
};

app.get(
  ["/api/doctor/bookings", "/doctor/bookings"],
  verifyDoctor,
  getDoctorBookings,
);

app.get(
  ["/api/doctor/bookings/:bookingId", "/doctor/bookings/:bookingId"],
  verifyDoctor,
  getDoctorBookingById,
);

// ======================================
// COMPLETE APPOINTMENT (assigned doctor only)
// PATCH /api/doctor/bookings/:bookingId/complete
// ======================================
//
// The doctor who owns the booking marks a consultation as finished once it has
// taken place — nothing is ever completed automatically. `verifyDoctor` plus
// the ownership check mean a patient (or another doctor) can never change the
// status, and the status filter inside the update makes the transition atomic:
// an appointment that is already Completed or Cancelled can never be completed
// again, even by two concurrent clicks.

const completeDoctorBooking = async (req, res) => {
  try {
    const { bookingId } = req.params;

    if (!isObjectIdString(bookingId)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID",
      });
    }

    const appointment = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(bookingId) },
    });

    if (!appointment) {
      return res.status(404).json({
        success: false,
        message: "Booking request not found",
      });
    }

    // Only the assigned doctor may complete their own appointment.
    if (!isOwnedByPatient(req.doctor.doctorId, appointment.doctorId)) {
      return res.status(403).json({
        success: false,
        message: "You can only complete your own appointments",
      });
    }

    const currentStatus = normalizeAppointmentStatus(
      appointment.status ?? appointment.bookingStatus,
    );

    if (currentStatus === "completed" || currentStatus === "cancelled") {
      return res.status(409).json({
        success: false,
        message: `This appointment is already ${currentStatus} and cannot be completed again.`,
      });
    }

    const now = new Date();

    // The doctor + status filters make the update atomic, so a concurrent
    // cancel (or a second click) can never produce a double transition.
    const updated = await appointmentsCollection.findOneAndUpdate(
      {
        _id: { $in: objectIdVariants(bookingId) },
        doctorId: { $in: objectIdVariants(req.doctor.doctorId) },
        status: { $regex: /^\s*(pending|confirmed)\s*$/i },
      },
      {
        $set: {
          status: "Completed",
          bookingStatus: "Completed",
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    if (!updated) {
      return res.status(409).json({
        success: false,
        message: "This appointment can no longer be completed.",
      });
    }

    const doctorMap = await buildDoctorMap(
      updated.doctorId ? [String(updated.doctorId)] : [],
    );
    const doctor = doctorMap.get(mapKey(updated.doctorId)) || null;

    res.status(200).json({
      success: true,
      message: "Appointment marked as completed",
      data: {
        booking: serializeBooking(updated, doctor),
      },
    });
  } catch (error) {
    console.error("Complete appointment error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to complete appointment",
    });
  }
};

app.patch(
  [
    "/api/doctor/bookings/:bookingId/complete",
    "/doctor/bookings/:bookingId/complete",
  ],
  verifyDoctor,
  completeDoctorBooking,
);

// ======================================
// STRIPE CHECKOUT PAYMENTS
// ======================================
//
// Payment flow (all state lives in the existing collections — no new ones):
//   `transactions`         — one payment record per appointment; paymentStatus
//                            moves pending -> paid | failed | expired | cancelled,
//                            and `processedEventIds` stores handled Stripe event
//                            ids so webhook replays are no-ops.
//   `appointments`         — the booking stays Pending/Unpaid until a *verified*
//                            payment (webhook signature or a direct Stripe API
//                            re-read) confirms it as Confirmed/Paid.
//   `consultationSlots`    — the slot stays "Booked" while payment is in
//                            progress and is released on cancel/expiry/failure.
//
// Endpoints:
//   POST /api/payments/checkout   validate a booking and price it from MongoDB
//   POST /api/payments/session    store the Stripe Checkout Session id
//   POST /api/payments/verify     owner-scoped payment + appointment status
//   POST /api/payments/release    release an unpaid, pending reservation
//   POST /api/payments/webhook    signature-verified settlement (raw body)
//
// Security: the client never supplies a price — `amount` always comes from the
// slot/doctor document in MongoDB — and only verified Stripe data (webhook
// signature or a server-side sessions.retrieve) can ever mark a payment paid.

const PAID_TRANSACTION_STATUSES = ["paid", "success"];
const CLOSED_UNPAID_STATUSES = ["cancelled", "canceled", "failed", "expired"];

const isPaidTransaction = (transaction) =>
  PAID_TRANSACTION_STATUSES.includes(
    String(transaction?.paymentStatus ?? "")
      .trim()
      .toLowerCase(),
  );

/** Newest payment record for an appointment (ObjectId or string id). */
const findLatestTransactionForAppointment = async (appointmentIdValue) => {
  if (!appointmentIdValue) return null;

  return transactionsCollection.findOne(
    { appointmentId: { $in: objectIdVariants(appointmentIdValue) } },
    { sort: { createdAt: -1 } },
  );
};

/**
 * Finds the payment record for a Stripe Checkout Session: first by the stored
 * session id, then by the metadata written when the session was created.
 */
const findTransactionForCheckoutSession = async (session) => {
  const sessionId = String(session?.id || "");

  if (sessionId) {
    const bySession = await transactionsCollection.findOne({
      stripeSessionId: sessionId,
    });

    if (bySession) return bySession;
  }

  const metadata = session?.metadata || {};
  const transactionId = String(metadata.transactionId || "");

  if (isObjectIdString(transactionId)) {
    const byTransactionId = await transactionsCollection.findOne({
      _id: { $in: objectIdVariants(transactionId) },
    });

    if (byTransactionId) return byTransactionId;
  }

  if (metadata.appointmentId) {
    return findLatestTransactionForAppointment(metadata.appointmentId);
  }

  return null;
};

/**
 * Frees the slot hold of an unpaid booking *without cancelling it*: the
 * appointment stays Pending/Unpaid so the patient can retry payment (the
 * checkout endpoint atomically re-claims the slot) or cancel it normally from
 * My Appointments, while the freed slot becomes bookable by other patients.
 * Paid or non-pending bookings are never touched — the status filter keeps
 * this atomic and idempotent.
 */
const releasePendingReservation = async (appointmentIdValue) => {
  const appointment = await appointmentsCollection.findOne({
    _id: { $in: objectIdVariants(appointmentIdValue) },
  });

  if (!appointment) return { released: false, reason: "not_found" };

  if (
    normalizeAppointmentStatus(
      appointment.status ?? appointment.bookingStatus,
    ) !== "pending"
  ) {
    return { released: false, reason: "not_pending" };
  }

  const paidTransaction = await transactionsCollection.findOne({
    appointmentId: { $in: objectIdVariants(appointment._id) },
    paymentStatus: { $in: PAID_TRANSACTION_STATUSES },
  });

  if (paidTransaction) return { released: false, reason: "paid" };

  const now = new Date();

  // `bookingActive: false` lifts the partial unique index
  // (`unique_active_booking_per_slot`) so another patient can claim the slot.
  const released = await appointmentsCollection.findOneAndUpdate(
    {
      _id: { $in: objectIdVariants(appointment._id) },
      status: { $regex: /^\s*pending\s*$/i },
    },
    {
      $set: {
        bookingActive: false,
        reservationReleasedAt: now,
        updatedAt: now,
      },
    },
    { returnDocument: "after" },
  );

  if (!released) return { released: false, reason: "not_pending" };

  const slotReleased = await releaseReservedSlot(
    getAppointmentSlotId(appointment),
    appointment._id,
  );

  return { released: true, slotReleased, appointment: released };
};

/**
 * Confirms a payment from a Stripe Checkout Session object. Only *verified*
 * session data reaches this function (webhook signature or a direct Stripe
 * API re-read), and every write is guarded by status filters so replaying the
 * same event twice changes nothing.
 */
const settleCheckoutSession = async (session, eventId = null) => {
  const sessionPaymentStatus = String(session?.payment_status || "");

  if (!["paid", "no_payment_required"].includes(sessionPaymentStatus)) {
    return { settled: false, reason: "not_paid" };
  }

  const transaction = await findTransactionForCheckoutSession(session);

  if (!transaction) {
    console.error(
      "Stripe payment: no CareSync transaction matches session",
      session?.id,
    );
    return { settled: false, reason: "no_transaction" };
  }

  if (
    eventId &&
    Array.isArray(transaction.processedEventIds) &&
    transaction.processedEventIds.includes(eventId)
  ) {
    return { settled: false, reason: "duplicate_event" };
  }

  const metadata = session.metadata || {};

  // Cross-check the verified Stripe amount against what we asked for. A
  // mismatch means this session does not belong to this record: refuse to
  // confirm and leave the record pending for manual review.
  const expectedMinor = Math.round(toNumber(transaction.amount, -1) * 100);
  const expectedCurrency = String(transaction.currency || "BDT").toUpperCase();
  const sessionCurrency = String(session.currency || "").toUpperCase();

  if (
    expectedCurrency !== "BDT" ||
    (sessionCurrency && sessionCurrency !== expectedCurrency) ||
    (Number.isInteger(session.amount_total) &&
      expectedMinor >= 0 &&
      session.amount_total !== expectedMinor) ||
    (metadata.patientId &&
      !isOwnedByPatient(transaction.patientId, metadata.patientId))
  ) {
    console.error("Stripe payment: refusing to settle mismatched session", {
      sessionId: session.id,
      expectedMinor,
      sessionAmount: session.amount_total,
      expectedCurrency,
      sessionCurrency,
    });
    return { settled: false, reason: "mismatch" };
  }

  const now = new Date();
  const paymentIntentId =
    typeof session.payment_intent === "string"
      ? session.payment_intent
      : session.payment_intent?.id || null;
  const appointmentIdValue =
    transaction.appointmentId ?? metadata.appointmentId ?? null;
  const slotIdValue = transaction.slotId ?? metadata.slotId ?? null;

  const recordEvent = async () => {
    if (!eventId) return;

    await transactionsCollection.updateOne(
      { _id: transaction._id },
      { $addToSet: { processedEventIds: eventId } },
    );
  };

  // 0) Load the appointment first. A cancelled or completed booking must never
  //    be paid (or flipped back to Confirmed) by a late Stripe event.
  if (appointmentIdValue) {
    const currentAppointment = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(appointmentIdValue) },
    });
    const currentState = currentAppointment
      ? normalizeAppointmentStatus(
          currentAppointment.status ?? currentAppointment.bookingStatus,
        )
      : null;

    if (currentState === "cancelled" || currentState === "completed") {
      await recordEvent();
      console.error(
        "Stripe payment ignored: the booking can no longer be paid:",
        String(transaction._id),
        currentState,
      );

      return { settled: false, reason: `appointment_${currentState}` };
    }
  }

  // 1) Make sure this booking still holds its slot before flipping the
  //    unique active-booking flag: a released slot is re-claimed only when it
  //    is free — one already taken by another patient is never stolen.
  let slotHeldByBooking = false;

  if (slotIdValue && appointmentIdValue) {
    const slotVariants = objectIdVariants(slotIdValue);
    const slot = await slotsCollection.findOne({ _id: { $in: slotVariants } });

    if (slot) {
      const linkedAppointmentId = slot.appointmentId ?? null;
      const isOurs =
        linkedAppointmentId !== null &&
        linkedAppointmentId !== undefined &&
        mapKey(linkedAppointmentId) === mapKey(appointmentIdValue);
      const slotStatus = normalizeSlotStatus(slot.status);

      if (slotStatus === "booked" && isOurs) {
        slotHeldByBooking = true;
      } else if (
        slotStatus === "available" &&
        (linkedAppointmentId === null ||
          linkedAppointmentId === undefined ||
          isOurs)
      ) {
        const reclaimed = await slotsCollection.updateOne(
          {
            _id: { $in: slotVariants },
            status: { $regex: /^\s*available\s*$/i },
          },
          {
            $set: {
              status: "Booked",
              bookedBy: transaction.patientId,
              bookedAt: now,
              appointmentId:
                toObjectId(appointmentIdValue) ?? appointmentIdValue,
              updatedAt: now,
            },
          },
        );

        slotHeldByBooking = reclaimed.modifiedCount > 0;
      } else {
        console.error(
          "Stripe payment: slot is held by another booking — confirming payment without re-linking the slot for manual review:",
          String(slot._id),
        );
      }
    }
  }

  // 2) Confirm the booking only while it is still Pending. This runs BEFORE
  //    the transaction is marked paid: if a cancel request won the race, the
  //    payment is left unsettled instead of ending up paid on a cancelled
  //    appointment. A cancelled or already-confirmed appointment is never
  //    overwritten.
  let confirmed = null;

  if (appointmentIdValue) {
    try {
      confirmed = await appointmentsCollection.findOneAndUpdate(
        {
          _id: { $in: objectIdVariants(appointmentIdValue) },
          status: { $regex: /^\s*pending\s*$/i },
        },
        {
          $set: {
            status: "Confirmed",
            bookingStatus: "Confirmed",
            bookingActive: slotHeldByBooking,
            paymentStatus: "Paid",
            paymentMethod: "stripe_checkout",
            stripeSessionId: String(session.id),
            stripePaymentIntentId: paymentIntentId,
            confirmedAt: now,
            updatedAt: now,
          },
        },
        { returnDocument: "after" },
      );
    } catch (error) {
      if (error?.code === 11000) {
        // Another active booking already holds this slot: confirm the payment
        // but leave the active flag off so the index stays consistent.
        confirmed = await appointmentsCollection.findOneAndUpdate(
          {
            _id: { $in: objectIdVariants(appointmentIdValue) },
            status: { $regex: /^\s*pending\s*$/i },
          },
          {
            $set: {
              status: "Confirmed",
              bookingStatus: "Confirmed",
              bookingActive: false,
              paymentStatus: "Paid",
              paymentMethod: "stripe_checkout",
              stripeSessionId: String(session.id),
              stripePaymentIntentId: paymentIntentId,
              confirmedAt: now,
              updatedAt: now,
            },
          },
          { returnDocument: "after" },
        );
      } else {
        throw error;
      }
    }

    if (!confirmed) {
      const fresh = await appointmentsCollection.findOne({
        _id: { $in: objectIdVariants(appointmentIdValue) },
      });
      const freshState = fresh
        ? normalizeAppointmentStatus(fresh.status ?? fresh.bookingStatus)
        : "missing";

      if (freshState !== "confirmed" && freshState !== "completed") {
        // The appointment was cancelled (or removed) while this payment was
        // being settled. Release any slot hold this attempt just re-claimed
        // and leave the payment record unsettled for manual follow-up.
        await releaseReservedSlot(slotIdValue, appointmentIdValue);
        await recordEvent();
        console.error(
          "Stripe payment not applied: the booking is no longer payable:",
          String(transaction._id),
          freshState,
        );

        return { settled: false, reason: `appointment_${freshState}` };
      }

      // Already confirmed by a concurrent settlement: continue below so the
      // transaction record is still marked paid.
      confirmed = fresh;
    }
  } else {
    console.error(
      "Stripe payment: settled transaction without an appointment id:",
      String(transaction._id),
    );
  }

  // 3) Mark the payment record paid (atomic: only from a non-paid state).
  const updatedTransaction = await transactionsCollection.findOneAndUpdate(
    {
      _id: transaction._id,
      paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
    },
    {
      $set: {
        paymentStatus: "paid",
        paidAt: now,
        updatedAt: now,
        stripeSessionId: String(session.id),
        stripePaymentIntentId: paymentIntentId,
        paymentMethod: "stripe_checkout",
      },
    },
    { returnDocument: "after" },
  );

  // 4) Record the handled event id so Stripe replays are recognised instantly.
  await recordEvent();

  return {
    settled: Boolean(updatedTransaction || confirmed),
    appointmentConfirmed: Boolean(confirmed),
    slotHeld: slotHeldByBooking,
  };
};

/**
 * Marks a Checkout Session that never produced a payment as failed/expired
 * and frees the held slot. An already-settled payment is never downgraded.
 */
const failCheckoutSession = async (session, eventId, finalStatus) => {
  const transaction = await findTransactionForCheckoutSession(session);

  if (!transaction) return { updated: false, reason: "no_transaction" };
  if (isPaidTransaction(transaction)) {
    return { updated: false, reason: "already_paid" };
  }

  // A newer Checkout Session for the same booking supersedes this one (the
  // patient pressed Pay Now again): only the session the record currently
  // waits on may expire or fail it.
  if (
    transaction.stripeSessionId &&
    transaction.stripeSessionId !== String(session?.id || "")
  ) {
    return { updated: false, reason: "stale_session" };
  }

  if (
    eventId &&
    Array.isArray(transaction.processedEventIds) &&
    transaction.processedEventIds.includes(eventId)
  ) {
    return { updated: false, reason: "duplicate_event" };
  }

  const now = new Date();
  const timestampField = finalStatus === "expired" ? "expiredAt" : "failedAt";
  const currentStatus = String(transaction.paymentStatus || "")
    .trim()
    .toLowerCase();
  const alreadyClosed = CLOSED_UNPAID_STATUSES.includes(currentStatus);

  // First terminal unpaid state wins: a patient-cancelled attempt stays
  // "cancelled" (not overwritten to "expired" when the expired event for the
  // same session arrives right after), and a failed attempt stays "failed".
  const updated = alreadyClosed
    ? null
    : await transactionsCollection.findOneAndUpdate(
        {
          _id: transaction._id,
          paymentStatus: {
            $nin: [...PAID_TRANSACTION_STATUSES, ...CLOSED_UNPAID_STATUSES],
          },
        },
        {
          $set: {
            paymentStatus: finalStatus,
            updatedAt: now,
            [timestampField]: now,
          },
        },
        { returnDocument: "after" },
      );

  if (eventId) {
    await transactionsCollection.updateOne(
      { _id: transaction._id },
      { $addToSet: { processedEventIds: eventId } },
    );
  }

  if (!transaction.appointmentId) return { updated: Boolean(updated) };

  const released = await releasePendingReservation(transaction.appointmentId);

  return {
    updated: Boolean(updated),
    released: released.released,
    slotReleased: Boolean(released.slotReleased),
    reason: released.reason,
  };
};

// ----------------------------------------------
// POST /api/payments/checkout — price a booking from MongoDB and stage the
// payment record. The slot is (re)reserved atomically here, at payment start.
// ----------------------------------------------

const createCheckoutIntent = async (req, res) => {
  try {
    const slotIdRaw = String(req.body?.slotId ?? "").trim();
    const bookingIdRaw = String(req.body?.bookingId ?? "").trim();
    let booking = null;

    if (isObjectIdString(slotIdRaw)) {
      // Preferred flow: the client sends the slot id alone. The patient's
      // pending booking, doctor and price are resolved from MongoDB using the
      // authenticated patient, never from client-supplied fields.
      const slot = await slotsCollection.findOne({
        _id: { $in: objectIdVariants(slotIdRaw) },
      });

      if (!slot) {
        return res.status(404).json({
          success: false,
          message: "The selected consultation slot no longer exists",
        });
      }

      booking = await appointmentsCollection.findOne(
        {
          patientId: { $in: objectIdVariants(req.patient.patientId) },
          slotId: { $in: objectIdVariants(slot._id) },
          status: { $regex: /^\s*pending\s*$/i },
        },
        { sort: { createdAt: -1, _id: -1 } },
      );

      if (!booking) {
        return res.status(409).json({
          success: false,
          message:
            "This consultation slot has no pending booking to pay for. Select the slot and choose Pay Now again.",
        });
      }
    } else if (isObjectIdString(bookingIdRaw)) {
      // Fallback for an existing pending booking that has no slot id.
      booking = await appointmentsCollection.findOne({
        _id: { $in: objectIdVariants(bookingIdRaw) },
      });

      if (!booking) {
        return res.status(404).json({
          success: false,
          message: "Booking not found",
        });
      }
    } else {
      return res.status(400).json({
        success: false,
        message: "A valid consultation slot ID is required",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, booking.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only pay for your own bookings",
      });
    }

    if (mapKey(booking.patientId) === mapKey(booking.doctorId)) {
      return res.status(403).json({
        success: false,
        message: "You cannot book a consultation with yourself",
      });
    }

    const bookingState = normalizeAppointmentStatus(
      booking.status ?? booking.bookingStatus,
    );

    if (bookingState === "confirmed" || bookingState === "completed") {
      return res.status(409).json({
        success: false,
        message: `This booking is already ${bookingState} and does not need payment.`,
      });
    }

    if (bookingState === "cancelled") {
      return res.status(409).json({
        success: false,
        message:
          "This booking was cancelled. Please book a new consultation slot.",
      });
    }

    if (formatBookingPaymentStatus(booking.paymentStatus) === "Paid") {
      return res.status(409).json({
        success: false,
        message: "This booking has already been paid for.",
      });
    }

    const doctor = await userCollection.findOne({
      _id: { $in: objectIdVariants(booking.doctorId) },
      role: { $regex: /^\s*doctor\s*$/i },
    });

    if (!doctor) {
      return res.status(404).json({
        success: false,
        message: "Doctor not found",
      });
    }

    if (
      String(doctor.accountStatus || "")
        .trim()
        .toLowerCase() === "suspended"
    ) {
      return res.status(409).json({
        success: false,
        message: "This doctor account is suspended and cannot accept payments",
      });
    }

    if (!isDoctorApprovedForBooking(doctor)) {
      return res.status(409).json({
        success: false,
        message: "This specialist is not currently accepting bookings",
      });
    }

    const slot = booking.slotId
      ? await slotsCollection.findOne({
          _id: { $in: objectIdVariants(booking.slotId) },
        })
      : null;

    if (!slot) {
      return res.status(409).json({
        success: false,
        message: "The consultation slot for this booking no longer exists",
      });
    }

    if (!isOwnedByPatient(booking.doctorId, slot.doctorId)) {
      return res.status(409).json({
        success: false,
        message: "The consultation slot does not belong to this doctor",
      });
    }

    if (isSlotExpired(slot)) {
      return res.status(409).json({
        success: false,
        message: "This consultation slot has already passed",
      });
    }

    // The price always comes from MongoDB (per-slot fee first, then the fee
    // stored on the booking, then the doctor profile) — never from the client.
    const slotFee = toNumber(slot.fee, NaN);
    const bookingFee = toNumber(booking.fee, NaN);
    const doctorFee = toNumber(doctor.consultationFee, NaN);
    const amount = [slotFee, bookingFee, doctorFee].find(
      (value) => Number.isFinite(value) && value > 0,
    );

    if (amount === undefined) {
      return res.status(409).json({
        success: false,
        message: "This consultation slot has no valid fee configured",
      });
    }

    const currency = String(booking.currency || "BDT")
      .trim()
      .toUpperCase();

    // CareSync consultations are charged in BDT only. Never convert the fee or
    // bill in another currency when Stripe cannot charge BDT.
    if (currency !== "BDT") {
      return res.status(409).json({
        success: false,
        message:
          "Only BDT consultation payments are supported. No currency conversion is performed.",
      });
    }

    // Atomically (re)claim the slot for this booking. A slot already held by
    // another appointment can never be paid for.
    const now = new Date();
    let heldByBooking = false;

    if (normalizeSlotStatus(slot.status) !== "booked") {
      // Released earlier (cancel/expiry): reserve it again at payment start.
      const reclaimed = await slotsCollection.findOneAndUpdate(
        { _id: slot._id, status: { $regex: /^\s*available\s*$/i } },
        {
          $set: {
            status: "Booked",
            bookedBy: booking.patientId,
            bookedAt: now,
            appointmentId: booking._id,
            updatedAt: now,
          },
        },
        { returnDocument: "after" },
      );

      heldByBooking = Boolean(reclaimed);
    } else {
      heldByBooking =
        slot.appointmentId !== null &&
        slot.appointmentId !== undefined &&
        mapKey(slot.appointmentId) === mapKey(booking._id);
    }

    if (!heldByBooking) {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot is no longer available. Please choose another slot.",
      });
    }

    // This booking holds the slot again, so re-arm the unique active-booking
    // index for it (release cleared the flag).
    await appointmentsCollection.updateOne(
      { _id: booking._id },
      {
        $set: { bookingActive: true, updatedAt: now },
        $unset: { reservationReleasedAt: "" },
      },
    );

    const paidTransaction = await transactionsCollection.findOne({
      appointmentId: { $in: objectIdVariants(booking._id) },
      paymentStatus: { $in: PAID_TRANSACTION_STATUSES },
    });

    if (paidTransaction) {
      return res.status(409).json({
        success: false,
        message: "This booking has already been paid for.",
      });
    }

    // Stage (or reuse) the payment record — one record per appointment keeps
    // payment history duplicate-free across retries.
    let transaction = await findLatestTransactionForAppointment(booking._id);

    if (transaction) {
      const reused = await transactionsCollection.findOneAndUpdate(
        {
          _id: transaction._id,
          paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
        },
        {
          $set: {
            amount,
            currency,
            paymentStatus: "pending",
            paymentMethod: "stripe_checkout",
            patientId: booking.patientId,
            patientName: booking.patientName,
            userId: booking.patientId,
            doctorId: booking.doctorId,
            doctorName: booking.doctorName,
            slotId: booking.slotId ?? null,
            updatedAt: now,
          },
          $unset: { cancelledAt: "", expiredAt: "", failedAt: "", paidAt: "" },
        },
        { returnDocument: "after" },
      );

      if (!reused) {
        return res.status(409).json({
          success: false,
          message: "This booking has already been paid for.",
        });
      }

      transaction = reused;
    } else {
      const document = {
        transactionId: `cs_tx_${crypto.randomUUID()}`,
        patientId: booking.patientId,
        patientName: booking.patientName,
        userId: booking.patientId,
        doctorId: booking.doctorId,
        doctorName: booking.doctorName,
        appointmentId: booking._id,
        slotId: booking.slotId ?? null,
        amount,
        currency,
        paymentMethod: "stripe_checkout",
        paymentStatus: "pending",
        processedEventIds: [],
        createdAt: now,
        updatedAt: now,
      };

      const inserted = await transactionsCollection.insertOne(document);
      transaction = { ...document, _id: inserted.insertedId };
    }

    return res.status(200).json({
      success: true,
      message:
        "Checkout is ready. Your slot stays reserved until payment completes.",
      data: {
        transactionId: String(transaction._id),
        transactionPublicId: String(transaction.transactionId),
        bookingId: String(booking._id),
        appointmentId: String(booking._id),
        slotId: booking.slotId ? String(booking.slotId) : null,
        doctorId: String(booking.doctorId),
        patientId: String(booking.patientId),
        doctorName: String(booking.doctorName || doctor.name || "Doctor"),
        date: toDateOnlyString(booking.date),
        startTime: String(booking.startTime || ""),
        endTime: String(booking.endTime || ""),
        mode: normalizeConsultationMode(booking.mode),
        amount,
        currency,
        paymentStatus: "pending",
        // The previously attached Checkout Session (if any) lets the checkout
        // route reuse an open session instead of creating a duplicate one.
        stripeSessionId: transaction.stripeSessionId || null,
      },
    });
  } catch (error) {
    if (error?.code === 11000) {
      return res.status(409).json({
        success: false,
        message:
          "This consultation slot has already been booked. Please choose another slot.",
      });
    }

    console.error("Create checkout error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to start checkout",
    });
  }
};

app.post(
  ["/api/payments/checkout", "/payments/checkout"],
  verifyPatient,
  createCheckoutIntent,
);

// ----------------------------------------------
// POST /api/payments/session — remember which Stripe Checkout Session belongs
// to this payment so the webhook, the success page and the cancel page can all
// correlate back to the same record.
// ----------------------------------------------

const attachCheckoutSession = async (req, res) => {
  try {
    const bookingIdRaw = String(req.body?.bookingId ?? "").trim();
    const sessionIdRaw = String(req.body?.sessionId ?? "").trim();

    if (!isObjectIdString(bookingIdRaw)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID",
      });
    }

    if (!/^cs_[A-Za-z0-9_]+$/.test(sessionIdRaw)) {
      return res.status(400).json({
        success: false,
        message: "Invalid Stripe Checkout Session id",
      });
    }

    const booking = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(bookingIdRaw) },
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking not found",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, booking.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only access your own bookings",
      });
    }

    // A cancelled (or completed) booking never gets a live payment session.
    const attachBookingState = normalizeAppointmentStatus(
      booking.status ?? booking.bookingStatus,
    );

    if (
      attachBookingState === "cancelled" ||
      attachBookingState === "completed"
    ) {
      return res.status(409).json({
        success: false,
        message: `This booking is ${attachBookingState} and cannot be paid for.`,
      });
    }

    const transaction = await findLatestTransactionForAppointment(booking._id);

    if (!transaction) {
      return res.status(404).json({
        success: false,
        message: "No payment is in progress for this booking",
      });
    }

    const updated = await transactionsCollection.findOneAndUpdate(
      {
        _id: transaction._id,
        paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
      },
      {
        $set: {
          stripeSessionId: sessionIdRaw,
          updatedAt: new Date(),
        },
      },
      { returnDocument: "after" },
    );

    if (!updated) {
      return res.status(409).json({
        success: false,
        message: "This booking has already been paid for.",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Checkout Session linked to the payment record",
      data: {
        transactionId: String(updated._id),
        bookingId: String(booking._id),
        stripeSessionId: sessionIdRaw,
      },
    });
  } catch (error) {
    console.error("Attach checkout session error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to store the checkout session",
    });
  }
};

app.post(
  ["/api/payments/session", "/payments/session"],
  verifyPatient,
  attachCheckoutSession,
);

// ----------------------------------------------
// POST /api/payments/verify — owner-scoped payment + booking status for the
// success page. Never trusts the caller: ownership comes from the Better Auth
// JWT, and when this server holds the Stripe secret key the Checkout Session
// is re-read from Stripe directly before anything is settled.
// ----------------------------------------------

const verifyCheckoutPayment = async (req, res) => {
  try {
    const sessionIdRaw = String(req.body?.sessionId ?? "").trim();
    const bookingIdRaw = String(req.body?.bookingId ?? "").trim();

    if (!sessionIdRaw && !bookingIdRaw) {
      return res.status(400).json({
        success: false,
        message: "A booking id or Stripe session id is required",
      });
    }

    let transaction = null;

    if (sessionIdRaw) {
      transaction = await transactionsCollection.findOne({
        stripeSessionId: sessionIdRaw,
      });
    }

    if (!transaction && isObjectIdString(bookingIdRaw)) {
      transaction = await findLatestTransactionForAppointment(bookingIdRaw);
    }

    if (!transaction) {
      return res.status(404).json({
        success: false,
        message: "Payment record not found",
      });
    }

    // A session id that does not match the located record is treated as
    // "not found" instead of leaking whether the record exists.
    if (
      sessionIdRaw &&
      transaction.stripeSessionId &&
      transaction.stripeSessionId !== sessionIdRaw
    ) {
      return res.status(404).json({
        success: false,
        message: "Payment record not found",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, transaction.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only verify your own payments",
      });
    }

    // Optional direct verification: with STRIPE_SECRET_KEY available to this
    // server, re-read the Checkout Session from Stripe and settle from that
    // verified answer instead of waiting for the webhook. If the session id
    // was never attached to the record (e.g. a transient backend error after
    // session creation), fall back to the requested session id only when its
    // metadata identifies this exact appointment + patient.
    if (stripeClient && !isPaidTransaction(transaction)) {
      const storedSessionId = String(transaction.stripeSessionId || "").trim();
      const requestedSessionId = /^cs_[A-Za-z0-9_]+$/.test(sessionIdRaw)
        ? sessionIdRaw
        : "";
      const candidateSessionId = storedSessionId || requestedSessionId;

      if (candidateSessionId) {
        try {
          const session =
            await stripeClient.checkout.sessions.retrieve(candidateSessionId);
          const meta = session.metadata || {};
          const belongsToTransaction =
            String(session.id) === storedSessionId ||
            (Boolean(meta.appointmentId) &&
              mapKey(meta.appointmentId) ===
                mapKey(transaction.appointmentId) &&
              (!meta.patientId ||
                isOwnedByPatient(transaction.patientId, meta.patientId)));

          if (belongsToTransaction) {
            await settleCheckoutSession(session, null);
          } else {
            console.warn(
              "Stripe session does not match this payment record:",
              candidateSessionId,
            );
          }
        } catch (stripeError) {
          console.error(
            "Stripe session re-verification failed:",
            stripeError?.message || stripeError,
          );
        }
      }
    }

    const [freshTransaction, booking] = await Promise.all([
      transactionsCollection.findOne({ _id: transaction._id }),
      transaction.appointmentId
        ? appointmentsCollection.findOne({
            _id: { $in: objectIdVariants(transaction.appointmentId) },
          })
        : null,
    ]);

    if (
      !booking ||
      !isOwnedByPatient(req.patient.patientId, booking.patientId)
    ) {
      return res.status(403).json({
        success: false,
        message: "You can only verify your own payments",
      });
    }

    const paymentStatus = String(
      freshTransaction?.paymentStatus ?? transaction.paymentStatus ?? "pending",
    )
      .trim()
      .toLowerCase();

    return res.status(200).json({
      success: true,
      message: "Payment status retrieved",
      data: {
        paymentStatus,
        appointmentStatus: normalizeAppointmentStatus(
          booking.status ?? booking.bookingStatus,
        ),
        amount: toNumber(freshTransaction?.amount ?? transaction.amount, 0),
        currency: String(
          freshTransaction?.currency ?? transaction.currency ?? "BDT",
        ).toUpperCase(),
        paidAt: toIsoString(freshTransaction?.paidAt ?? null),
        stripeSessionId: freshTransaction?.stripeSessionId || null,
        transactionId: String(transaction._id),
        bookingId: String(booking._id),
        booking: serializeBooking(booking, null),
      },
    });
  } catch (error) {
    console.error("Verify payment error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to verify payment",
    });
  }
};

app.post(
  ["/api/payments/verify", "/payments/verify"],
  verifyPatient,
  verifyCheckoutPayment,
);

// ======================================
// PATIENT REVIEWS — rate a completed, paid consultation
// ======================================
//
//   GET  /api/reviews/eligibility/:appointmentId  (patient) can this
//                                                  appointment be reviewed?
//   GET  /api/reviews/doctor/:doctorId            public doctor's reviews.
//   POST /api/reviews                             (patient) submit a review.
//
// The reviewed doctor and the patient are always derived from the appointment
// document in MongoDB — the request body is only trusted for `rating` and
// `comment`. Ownership, Stripe settlement and the `Completed` status are all
// re-checked server-side, and the partial unique index on `appointmentId`
// (see `ensureReviewIndexes`) makes "one review per appointment" a database
// guarantee even when two requests race.

const REVIEW_MIN_COMMENT_LENGTH = 10;
const REVIEW_MAX_COMMENT_LENGTH = 2000;

/**
 * Confirms that a settled Stripe payment record exists for this appointment.
 * `settleCheckoutSession()` only marks a transaction paid after verifying the
 * Checkout Session with Stripe, so the transaction record is the source of
 * truth for "successful and verified Stripe payment".
 */
const hasVerifiedStripePayment = async (appointment) => {
  const transaction = await transactionsCollection.findOne({
    appointmentId: { $in: objectIdVariants(appointment._id) },
    paymentStatus: { $in: PAID_TRANSACTION_STATUSES },
    stripeSessionId: { $type: "string", $ne: "" },
  });

  if (!transaction) return false;

  // If the appointment links a specific Checkout Session, the paid transaction
  // must be that exact session — not an unrelated payment record.
  if (appointment.stripeSessionId) {
    return (
      String(appointment.stripeSessionId) ===
      String(transaction.stripeSessionId)
    );
  }

  return true;
};

/**
 * Server-side review gate. Returns the flags the UI needs plus whether the
 * appointment may be reviewed right now, so one function drives both the
 * eligibility endpoint and the write path.
 */
const evaluateReviewEligibility = async (appointment) => {
  const status = normalizeAppointmentStatus(
    appointment.status ?? appointment.bookingStatus,
  );
  const paymentStatus = normalizePaymentStatus(appointment.paymentStatus);
  const paid =
    PAID_TRANSACTION_STATUSES.includes(paymentStatus) &&
    (await hasVerifiedStripePayment(appointment));
  const completed = status === "completed";

  return {
    status,
    paymentStatus,
    paid,
    completed,
    eligible: paid && completed,
  };
};

/**
 * Loads an appointment the authenticated patient owns. Sends the error
 * response itself and returns null when the request must stop.
 */
const loadOwnAppointment = async (req, res) => {
  const appointmentId = String(req.params?.appointmentId ?? "").trim();

  if (!isObjectIdString(appointmentId)) {
    res.status(400).json({ success: false, message: "Invalid appointment ID" });
    return null;
  }

  const appointment = await appointmentsCollection.findOne({
    _id: { $in: objectIdVariants(appointmentId) },
  });

  if (!appointment) {
    res.status(404).json({ success: false, message: "Appointment not found" });
    return null;
  }

  if (!isOwnedByPatient(req.patient.patientId, appointment.patientId)) {
    res.status(403).json({
      success: false,
      message: "You can only review your own appointments",
    });
    return null;
  }

  return appointment;
};

/** GET /api/reviews/eligibility/:appointmentId — patient only. */
const getReviewEligibility = async (req, res) => {
  try {
    const appointment = await loadOwnAppointment(req, res);
    if (!appointment) return;

    const eligibility = await evaluateReviewEligibility(appointment);

    const existingReview = await reviewsCollection.findOne({
      appointmentId: { $in: objectIdVariants(appointment._id) },
    });

    const alreadyReviewed = Boolean(existingReview);

    // Paid but not finished yet: the appointment card shows this exact
    // message so the patient knows the review form will unlock later.
    const reason = alreadyReviewed
      ? "You have already reviewed this consultation."
      : eligibility.eligible
        ? null
        : eligibility.paid
          ? "You can review this doctor after your consultation is completed."
          : "Payment for this consultation is not confirmed yet.";

    res.status(200).json({
      success: true,
      message: "Review eligibility loaded",
      data: {
        appointmentId: String(appointment._id),
        doctorId: appointment.doctorId ? String(appointment.doctorId) : null,
        status: eligibility.status,
        paymentStatus: eligibility.paymentStatus,
        paid: eligibility.paid,
        completed: eligibility.completed,
        eligible: eligibility.eligible && !alreadyReviewed,
        alreadyReviewed,
        reason,
        review: existingReview
          ? {
              rating: getReviewRating(existingReview),
              comment: getReviewComment(existingReview),
              createdAt:
                existingReview.createdAt ||
                existingReview.reviewedAt ||
                existingReview.date ||
                null,
            }
          : null,
      },
    });
  } catch (error) {
    console.error("Review eligibility error:", error);

    res.status(500).json({
      success: false,
      message: "Could not load review eligibility",
    });
  }
};

app.get(
  [
    "/api/reviews/eligibility/:appointmentId",
    "/reviews/eligibility/:appointmentId",
  ],
  verifyPatient,
  getReviewEligibility,
);

/** GET /api/reviews/doctor/:doctorId — public, no auth required. */
const getDoctorReviewsRoute = async (req, res) => {
  try {
    const doctorId = String(req.params?.doctorId ?? "").trim();

    if (!isObjectIdString(doctorId)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid doctor ID" });
    }

    const doctorVariants = objectIdVariants(doctorId);

    const [reviewDocs, doctorDoc, statsMap] = await Promise.all([
      reviewsCollection
        .find({ doctorId: { $in: doctorVariants } })
        .sort({ createdAt: -1, date: -1, reviewedAt: -1 })
        .limit(50)
        .toArray(),
      userCollection.findOne({ _id: { $in: doctorVariants } }),
      buildDoctorReviewStats([doctorId]),
    ]);
    const reviewerNames = await buildReviewerNameMap(reviewDocs);

    res.status(200).json({
      success: true,
      message: "Doctor reviews loaded",
      data: {
        doctorId,
        doctorName: doctorDoc?.name || "",
        reviews: reviewDocs
          .map((doc) => serializePublicReview(doc, reviewerNames))
          .filter((review) => review.rating !== null),
        stats: statsMap.get(mapKey(doctorDoc?._id ?? doctorId)) ?? {
          rating: null,
          reviewCount: 0,
        },
      },
    });
  } catch (error) {
    console.error("Doctor reviews error:", error);

    res.status(500).json({
      success: false,
      message: "Could not load reviews",
    });
  }
};

app.get(
  ["/api/reviews/doctor/:doctorId", "/reviews/doctor/:doctorId"],
  getDoctorReviewsRoute,
);

/** POST /api/reviews — patient only; appointment must be paid + completed. */
const createReview = async (req, res) => {
  try {
    const appointmentIdRaw = String(req.body?.appointmentId ?? "").trim();

    if (!isObjectIdString(appointmentIdRaw)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid appointment ID" });
    }

    const appointment = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(appointmentIdRaw) },
    });

    if (!appointment) {
      return res
        .status(404)
        .json({ success: false, message: "Appointment not found" });
    }

    // Never trust a client-supplied patient/doctor: ownership comes from the
    // appointment document, and the patient id comes from the JWT.
    if (!isOwnedByPatient(req.patient.patientId, appointment.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only review your own appointments",
      });
    }

    const eligibility = await evaluateReviewEligibility(appointment);

    if (!eligibility.eligible) {
      return res.status(409).json({
        success: false,
        message: eligibility.paid
          ? "You can review this doctor after your consultation is completed."
          : "Payment for this consultation is not confirmed yet.",
      });
    }

    // Friendly duplicate check before the unique index rejects the insert.
    const existing = await reviewsCollection.findOne({
      appointmentId: { $in: objectIdVariants(appointment._id) },
    });

    if (existing) {
      return res.status(409).json({
        success: false,
        message: "You have already reviewed this consultation.",
      });
    }

    const rating = Number(req.body?.rating);

    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({
        success: false,
        message: "Rating must be a whole number between 1 and 5",
      });
    }

    const comment = String(req.body?.comment ?? "").trim();

    if (comment.length < REVIEW_MIN_COMMENT_LENGTH) {
      return res.status(400).json({
        success: false,
        message: `Please write at least ${REVIEW_MIN_COMMENT_LENGTH} characters`,
      });
    }

    if (comment.length > REVIEW_MAX_COMMENT_LENGTH) {
      return res.status(400).json({
        success: false,
        message: `Your review cannot exceed ${REVIEW_MAX_COMMENT_LENGTH} characters`,
      });
    }

    // Doctor identity (including profile image URL) is always derived from the
    // trusted `user` collection. The patient comes from the appointment and the
    // verified JWT; no patient email or client-supplied doctor data is stored.
    const doctorDoc = appointment.doctorId
      ? await userCollection.findOne({
          _id: { $in: objectIdVariants(appointment.doctorId) },
        })
      : null;

    const now = new Date();

    const reviewDoc = {
      appointmentId: appointment._id,
      patientId: appointment.patientId ?? req.patient.patientId,
      doctorId: appointment.doctorId ?? null,
      doctorEmail: doctorDoc?.email || "",
      doctorName: doctorDoc?.name || "",
      doctorImage: doctorDoc?.image || "",
      rating,
      comment,
      createdAt: now,
      updatedAt: now,
    };

    let insertedId;

    try {
      const result = await reviewsCollection.insertOne(reviewDoc);
      insertedId = result.insertedId;
    } catch (insertError) {
      // 11000 = duplicate key: a concurrent request already reviewed this
      // appointment, so the unique index wins the race.
      if (insertError?.code === 11000) {
        return res.status(409).json({
          success: false,
          message: "You have already reviewed this consultation.",
        });
      }
      throw insertError;
    }

    // Recompute the doctor's live stats so the UI can refresh immediately.
    const statsMap = await buildDoctorReviewStats(
      appointment.doctorId ? [appointment.doctorId] : [],
    );
    const stats = (appointment.doctorId &&
      statsMap.get(mapKey(appointment.doctorId))) || {
      rating: null,
      reviewCount: 0,
    };

    res.status(201).json({
      success: true,
      message: "Review submitted successfully",
      data: {
        id: String(insertedId),
        appointmentId: String(appointment._id),
        doctorId: appointment.doctorId ? String(appointment.doctorId) : null,
        rating,
        comment,
        createdAt: now,
        stats,
      },
    });
  } catch (error) {
    console.error("Create review error:", error);

    res.status(500).json({
      success: false,
      message: "Could not submit review",
    });
  }
};

app.post(["/api/reviews", "/reviews"], verifyPatient, createReview);

/**
 * GET /api/reviews/stats/:doctorId — public aggregation of a doctor's live
 * average rating and total valid review count.
 */
app.get(
  ["/api/reviews/stats/:doctorId", "/reviews/stats/:doctorId"],
  async (req, res) => {
    try {
      const doctorId = String(req.params?.doctorId ?? "").trim();

      if (!isObjectIdString(doctorId)) {
        return res
          .status(400)
          .json({ success: false, message: "Invalid doctor ID" });
      }

      const statsMap = await buildDoctorReviewStats([doctorId]);

      res.status(200).json({
        success: true,
        message: "Doctor rating statistics loaded",
        data: {
          doctorId,
          ...(statsMap.get(mapKey(doctorId)) ?? {
            rating: null,
            reviewCount: 0,
          }),
        },
      });
    } catch (error) {
      console.error("Doctor review stats error:", error);

      res.status(500).json({
        success: false,
        message: "Could not load doctor rating statistics",
      });
    }
  },
);

/**
 * GET /api/reviews/recent — public recent reviews with doctor profile details
 * resolved from the trusted `user` collection (patientEmail is never exposed).
 */
app.get(["/api/reviews/recent", "/reviews/recent"], async (req, res) => {
  try {
    const limit = Math.min(parsePositiveInteger(req.query.limit, 10), 50);
    const reviewDocs = await reviewsCollection
      .find({})
      .sort({ createdAt: -1 })
      .limit(limit)
      .toArray();
    const reviewerNames = await buildReviewerNameMap(reviewDocs);

    const doctorVariants = [
      ...new Map(
        reviewDocs
          .filter((doc) => doc.doctorId !== null && doc.doctorId !== undefined)
          .flatMap((doc) => objectIdVariants(doc.doctorId))
          .map((variant) => [mapKey(variant), variant]),
      ).values(),
    ];
    const doctorDocs = doctorVariants.length
      ? await userCollection
          .find({ _id: { $in: doctorVariants } })
          .project({ name: 1, image: 1, department: 1, specialtyTitle: 1 })
          .toArray()
      : [];
    const doctorMap = new Map(doctorDocs.map((doc) => [mapKey(doc._id), doc]));

    const reviews = reviewDocs
      .filter((doc) => getReviewRating(doc) !== null)
      .map((doc) => {
        const doctor = doctorMap.get(mapKey(doc.doctorId));

        return {
          ...serializePublicReview(doc, reviewerNames),
          doctorId: doc.doctorId ? String(doc.doctorId) : null,
          doctorName: doctor?.name || doc.doctorName || "",
          doctorImage: doctor?.image || doc.doctorImage || "",
          specialty: doctor?.department || doctor?.specialtyTitle || "",
        };
      });

    res.status(200).json({
      success: true,
      message: "Recent reviews loaded",
      data: { reviews },
    });
  } catch (error) {
    console.error("Recent reviews error:", error);

    res.status(500).json({
      success: false,
      message: "Could not load recent reviews",
    });
  }
});

/**
 * GET /api/reviews/top-rated — dynamic Top 6 Rated Doctors aggregation.
 * Groups valid (1-5) reviews by doctor, sorts by the unrounded average rating
 * descending with total review count as the tie-breaker, joins only approved,
 * verified, active doctor profiles, and returns at most six doctors with at
 * least one valid review.
 */
const TOP_RATED_DOCTORS_LIMIT = 6;

app.get(["/api/reviews/top-rated", "/reviews/top-rated"], async (_req, res) => {
  try {
    const rows = await reviewsCollection
      .aggregate([
        { $match: { doctorId: { $exists: true, $ne: null } } },
        {
          $project: {
            doctorKey: { $toLower: { $toString: "$doctorId" } },
            ratingValue: publicReviewRatingValueExpression,
          },
        },
        { $match: { ratingValue: { $gte: 1, $lte: 5 } } },
        {
          $group: {
            _id: "$doctorKey",
            averageRating: { $avg: "$ratingValue" },
            reviewCount: { $sum: 1 },
          },
        },
        { $match: { reviewCount: { $gt: 0 } } },
        { $sort: { averageRating: -1, reviewCount: -1, _id: 1 } },
        {
          $lookup: {
            from: "user",
            let: { doctorKey: "$_id" },
            pipeline: [
              {
                $match: {
                  $expr: {
                    $and: [
                      {
                        $eq: [
                          { $toLower: { $toString: "$_id" } },
                          "$$doctorKey",
                        ],
                      },
                      {
                        $eq: [
                          { $toLower: { $ifNull: ["$role", ""] } },
                          "doctor",
                        ],
                      },
                      {
                        $eq: [
                          { $toLower: { $ifNull: ["$verificationStatus", ""] } },
                          "approved",
                        ],
                      },
                      {
                        $eq: [
                          { $ifNull: ["$verifiedSpecialist", false] },
                          true,
                        ],
                      },
                      {
                        $ne: [
                          {
                            $toLower: {
                              $ifNull: ["$accountStatus", "active"],
                            },
                          },
                          "suspended",
                        ],
                      },
                    ],
                  },
                },
              },
              { $limit: 1 },
            ],
            as: "doctorDocs",
          },
        },
        // Drop doctors that did not pass the approved/verified lookup before
        // applying the cap so ineligible doctors never consume a Top 6 slot.
        { $unwind: "$doctorDocs" },
        { $limit: TOP_RATED_DOCTORS_LIMIT },
      ])
      .toArray();

    const doctors = rows.map((row) => ({
      ...serializeFeaturedDoctor(row.doctorDocs, {
        rating: Math.round(row.averageRating * 10) / 10,
        reviewCount: row.reviewCount,
      }),
      averageRating: row.averageRating,
    }));

    res.status(200).json({
      success: true,
      message: "Top rated doctors loaded",
      data: { doctors },
    });
  } catch (error) {
    console.error("Top rated doctors error:", error);

    res.status(500).json({
      success: false,
      message: "Could not load top rated doctors",
    });
  }
});

// ----------------------------------------------
// POST /api/payments/release — release the pending reservation of an unpaid
// booking (used by the cancel page). Confirmed, completed or already-paid
// bookings are never released or cancelled here.
// ----------------------------------------------

const releaseCheckoutReservation = async (req, res) => {
  try {
    const bookingIdRaw = String(req.body?.bookingId ?? "").trim();

    if (!isObjectIdString(bookingIdRaw)) {
      return res.status(400).json({
        success: false,
        message: "Invalid booking ID",
      });
    }

    const booking = await appointmentsCollection.findOne({
      _id: { $in: objectIdVariants(bookingIdRaw) },
    });

    if (!booking) {
      return res.status(404).json({
        success: false,
        message: "Booking not found",
      });
    }

    if (!isOwnedByPatient(req.patient.patientId, booking.patientId)) {
      return res.status(403).json({
        success: false,
        message: "You can only manage your own bookings",
      });
    }

    const bookingState = normalizeAppointmentStatus(
      booking.status ?? booking.bookingStatus,
    );

    if (bookingState !== "pending") {
      return res.status(409).json({
        success: false,
        message: `This booking is already ${bookingState}. No reservation was released.`,
        data: {
          released: false,
          slotReleased: false,
          booking: serializeBooking(booking, null),
        },
      });
    }

    if (formatBookingPaymentStatus(booking.paymentStatus) === "Paid") {
      return res.status(409).json({
        success: false,
        message:
          "This booking has already been paid for. No reservation was released.",
        data: {
          released: false,
          slotReleased: false,
          booking: serializeBooking(booking, null),
        },
      });
    }

    const now = new Date();

    // Abandon any unfinished payment attempt for this booking (paid records
    // are excluded by the filter, so a racing settlement always wins).
    await transactionsCollection.updateMany(
      {
        appointmentId: { $in: objectIdVariants(booking._id) },
        paymentStatus: { $nin: PAID_TRANSACTION_STATUSES },
      },
      {
        $set: {
          paymentStatus: "cancelled",
          cancelledAt: now,
          updatedAt: now,
        },
      },
    );

    // Report the cancelled payment attempt's Stripe Session id so the caller
    // (the Next.js release route) can expire it server-side and prevent a late
    // payment on a slot that is no longer reserved.
    const cancelledAttempt = await findLatestTransactionForAppointment(
      booking._id,
    );
    const cancelledSessionId = cancelledAttempt?.stripeSessionId || null;

    const releaseResult = await releasePendingReservation(booking._id);

    if (!releaseResult.released) {
      // Raced with a webhook — re-read so the caller gets the real state.
      const fresh = await appointmentsCollection.findOne({
        _id: { $in: objectIdVariants(booking._id) },
      });

      const freshState = fresh
        ? normalizeAppointmentStatus(fresh.status ?? fresh.bookingStatus)
        : bookingState;
      const freshPaid =
        fresh && formatBookingPaymentStatus(fresh.paymentStatus) === "Paid";

      if (fresh && (freshState !== "pending" || freshPaid)) {
        return res.status(409).json({
          success: false,
          message: `This booking is already ${freshPaid ? "paid" : freshState}. No reservation was released.`,
          data: {
            released: false,
            slotReleased: false,
            booking: serializeBooking(fresh, null),
          },
        });
      }

      return res.status(200).json({
        success: true,
        message: "There was no active reservation to release",
        data: {
          released: false,
          slotReleased: false,
          stripeSessionId: cancelledSessionId,
          booking: serializeBooking(fresh ?? booking, null),
        },
      });
    }

    const releasedBooking = releaseResult.appointment ?? booking;

    return res.status(200).json({
      success: true,
      message: releaseResult.slotReleased
        ? "Your consultation slot has been released. The booking stays unpaid, so you can try again or pick another slot."
        : "Your booking is no longer holding a slot. You can try again or pick another slot.",
      data: {
        released: true,
        slotReleased: Boolean(releaseResult.slotReleased),
        stripeSessionId: cancelledSessionId,
        booking: serializeBooking(releasedBooking, null),
      },
    });
  } catch (error) {
    console.error("Release payment reservation error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to release the reservation",
    });
  }
};

app.post(
  ["/api/payments/release", "/payments/release"],
  verifyPatient,
  releaseCheckoutReservation,
);

// ----------------------------------------------
// POST /api/payments/webhook — Stripe's server-to-server callback. Mounted
// behind the raw-body parser registered at the top of this file, verified
// with `STRIPE_WEBHOOK_SECRET`, and idempotent through `processedEventIds`.
// ----------------------------------------------

const handleStripeWebhook = async (req, res) => {
  if (!stripeWebhookSecret) {
    console.error(
      "Stripe webhook received but STRIPE_WEBHOOK_SECRET is not set. " +
        "Add it to server-2/.env (Stripe Dashboard -> Developers -> Webhooks) so payments can be confirmed.",
    );

    return res
      .status(500)
      .json({ error: "Webhook signing secret is not configured" });
  }

  if (!Buffer.isBuffer(req.body)) {
    return res
      .status(400)
      .json({ error: "Stripe webhook requires the raw request body" });
  }

  const signature = req.headers["stripe-signature"];

  if (!signature) {
    return res.status(400).json({ error: "Missing Stripe-Signature header" });
  }

  let event;

  try {
    event = stripeVerifier.webhooks.constructEvent(
      req.body,
      signature,
      stripeWebhookSecret,
    );
  } catch (error) {
    console.error(
      "Stripe webhook signature verification failed:",
      error?.message || error,
    );

    return res.status(400).json({
      error: `Webhook Error: ${error?.message || "invalid signature"}`,
    });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data.object;

        if (
          session.payment_status === "paid" ||
          session.payment_status === "no_payment_required"
        ) {
          const result = await settleCheckoutSession(session, event.id);

          console.log(
            "Stripe webhook: checkout.session.completed",
            session.id,
            result,
          );
        } else {
          // Async payment methods (bank transfer, etc.) settle later through
          // checkout.session.async_payment_succeeded.
          console.log(
            "Stripe webhook: checkout session completed with payment_status",
            session.payment_status,
            session.id,
          );
        }
        break;
      }

      case "checkout.session.async_payment_succeeded": {
        const session = event.data.object;
        const result = await settleCheckoutSession(session, event.id);

        console.log(
          "Stripe webhook: checkout.session.async_payment_succeeded",
          session.id,
          result,
        );
        break;
      }

      case "checkout.session.async_payment_failed": {
        const session = event.data.object;
        const result = await failCheckoutSession(session, event.id, "failed");

        console.log(
          "Stripe webhook: checkout.session.async_payment_failed",
          session.id,
          result,
        );
        break;
      }

      case "checkout.session.expired": {
        const session = event.data.object;
        const result = await failCheckoutSession(session, event.id, "expired");

        console.log(
          "Stripe webhook: checkout.session.expired",
          session.id,
          result,
        );
        break;
      }

      default:
        // Other Stripe events don't change CareSync booking state.
        break;
    }

    return res.status(200).json({ received: true });
  } catch (error) {
    console.error("Stripe webhook handling error:", error);

    // 500 makes Stripe retry; every settlement write is idempotent.
    return res.status(500).json({ error: "Webhook handler failed" });
  }
};

app.post("/api/payments/webhook", handleStripeWebhook);

// ======================================
// Admin Dashboard
// ======================================
//
// Admin endpoints reuse the Better Auth JWT already verified for the patient
// and doctor workspaces: `verifyAdmin` validates the bearer token against the
// shared JWKS and then re-reads the caller's role from the `user` collection,
// so neither a role nor a user id supplied by the frontend is ever trusted.
//
// Existing collections read here:
// `user`           — Better Auth users (role, verificationStatus, documents)
// `appointments`   — appointment documents (see patient dashboard notes)
// `transactions`   — payment records (see patient dashboard notes)

const ADMIN_ROLE_VALUES = ["admin", "doctor", "patient"];

const escapeRegex = (value) =>
  String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const parsePagination = (query = {}, defaultLimit = 10, maxLimit = 50) => {
  const page = Math.max(1, Number(query.page) || 1);
  const limit = Math.min(
    maxLimit,
    Math.max(1, Number(query.limit) || defaultLimit),
  );

  return { page, limit, skip: (page - 1) * limit };
};

const buildPagination = (total, page, limit) => ({
  total,
  page,
  limit,
  totalPages: Math.max(1, Math.ceil(total / limit)),
});

const isDateOnlyString = (value) =>
  /^\d{4}-\d{2}-\d{2}$/.test(String(value || "")) &&
  !Number.isNaN(new Date(`${value}T00:00:00Z`).getTime());

/**
 * Rejects a non-empty filter whose value is not in `allowed`. Responds 400 and
 * returns `false` when invalid, so handlers can `return` early; a missing
 * filter is always valid.
 */
const validateFilter = (res, value, allowed, label) => {
  const raw = String(value ?? "")
    .trim()
    .toLowerCase();

  if (raw && !allowed.includes(raw)) {
    res.status(400).json({
      success: false,
      message: `Invalid ${label}. Use one of: ${allowed.join(", ")}.`,
    });
    return false;
  }

  return true;
};

/** Like `validateFilter`, but for `YYYY-MM-DD` date bounds. */
const validateDateBound = (res, value, label) => {
  const raw = String(value ?? "").trim();

  if (raw && !isDateOnlyString(raw)) {
    res.status(400).json({
      success: false,
      message: `${label} must use the YYYY-MM-DD format.`,
    });
    return false;
  }

  return true;
};

const normalizeVerificationStatus = (value) => {
  const status = String(value ?? "")
    .trim()
    .toLowerCase();

  if (["approved", "verified", "active"].includes(status)) return "approved";
  if (["rejected", "declined", "denied"].includes(status)) return "rejected";

  return "pending";
};

/** Accounts without an `accountStatus` field are active by definition. */
const getAccountStatus = (doc) => {
  const status = String(doc?.accountStatus ?? "")
    .trim()
    .toLowerCase();

  return status === "suspended" ? "suspended" : "active";
};

const isDoctorSuspended = (doc) => getAccountStatus(doc) === "suspended";

const DOCTOR_DOCUMENT_FIELDS = [
  ["documents", "Submitted document"],
  ["medicalLicense", "Medical license"],
  ["licenseDocument", "Medical license"],
  ["certificates", "Certificate"],
  ["credentials", "Credential"],
];

/**
 * Collects document links a doctor submitted with the application. Sign-up
 * does not upload files yet, so most accounts have none and the admin UI is
 * expected to render an empty state instead of broken previews.
 */
const serializeDoctorDocuments = (doc) => {
  const documents = [];

  const push = (value, label) => {
    if (!value) return;

    if (typeof value === "string") {
      if (/^https?:\/\//i.test(value)) {
        documents.push({ name: label, url: value, type: "link" });
      }
      return;
    }

    if (Array.isArray(value)) {
      value.forEach((item, index) => push(item, `${label} ${index + 1}`));
      return;
    }

    if (typeof value === "object") {
      const url =
        value.url || value.link || value.href || value.fileUrl || null;

      if (typeof url === "string" && /^https?:\/\//i.test(url)) {
        documents.push({
          name: String(value.name || value.label || value.fileName || label),
          url,
          type: /\.(png|jpe?g|webp|gif|svg)(\?|#|$)/i.test(url)
            ? "image"
            : "file",
        });
      }
    }
  };

  DOCTOR_DOCUMENT_FIELDS.forEach(([field, label]) => push(doc?.[field], label));

  return documents;
};

const serializeAdminDoctor = (doc) => ({
  id: String(doc._id),
  name: doc.name || "Doctor",
  email: doc.email || "",
  image: doc.image || null,
  specialty: doc.department || doc.specialtyTitle || "",
  specialtyTitle: doc.specialtyTitle || "",
  department: doc.department || "",
  clinic: doc.clinic || "",
  city: doc.city || "",
  licenseNumber: doc.licenseNumber || "",
  consultationFee: doc.consultationFee || "",
  verificationStatus: normalizeVerificationStatus(doc.verificationStatus),
  verifiedSpecialist: doc.verifiedSpecialist === true,
  accountStatus: getAccountStatus(doc),
  suspensionReason: doc.suspensionReason || null,
  suspendedAt: toIsoString(doc.suspendedAt),
  reactivatedAt: toIsoString(doc.reactivatedAt),
  rejectionReason: doc.rejectionReason || null,
  reviewedAt: toIsoString(doc.reviewedAt ?? doc.verifiedAt ?? doc.rejectedAt),
  reviewedBy:
    doc.reviewedBy !== null && doc.reviewedBy !== undefined
      ? String(doc.reviewedBy)
      : null,
  applicationDate: toIsoString(doc.createdAt),
  createdAt: toIsoString(doc.createdAt),
  updatedAt: toIsoString(doc.updatedAt),
  documents: serializeDoctorDocuments(doc),
});

/** User list rows: no password, session, or other authentication material. */
const serializeAdminUser = (doc) => {
  const rawRole = String(doc.role || "")
    .trim()
    .toLowerCase();
  const role = ADMIN_ROLE_VALUES.includes(rawRole) ? rawRole : "patient";

  return {
    id: String(doc._id),
    name: doc.name || "User",
    email: doc.email || "",
    role,
    image: doc.image || null,
    emailVerified: doc.emailVerified === true,
    verificationStatus:
      role === "doctor"
        ? normalizeVerificationStatus(doc.verificationStatus)
        : null,
    accountStatus: getAccountStatus(doc),
    createdAt: toIsoString(doc.createdAt),
    updatedAt: toIsoString(doc.updatedAt),
  };
};

const verifyAdmin = async (req, res, next) => {
  try {
    // The admin workspace sends `Authorization: Bearer <Better Auth JWT>`.
    // The signature is verified against the shared JWKS, then the role is
    // read from the database — a client-supplied role is never accepted.
    const authorization = req.headers.authorization || "";
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);

    if (!bearerMatch) {
      return res.status(401).json({
        success: false,
        message: "Authentication required. Please sign in again.",
      });
    }

    const tokenPayload = await verifyAuthToken(bearerMatch[1].trim());

    if (!tokenPayload) {
      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please sign in again.",
      });
    }

    const tokenUserId = String(tokenPayload?.sub ?? "");
    const tokenEmail = normalizeEmail(tokenPayload?.email);

    let admin = null;

    if (isObjectIdString(tokenUserId)) {
      admin = await userCollection.findOne({
        _id: { $in: objectIdVariants(tokenUserId) },
      });
    }

    if (!admin && tokenEmail) {
      admin = await findUserByEmail(tokenEmail);
    }

    if (!admin) {
      return res.status(401).json({
        success: false,
        message: "Account not found. Please sign in again.",
      });
    }

    if (
      String(admin.role || "")
        .trim()
        .toLowerCase() !== "admin"
    ) {
      return res.status(403).json({
        success: false,
        message: "Administrator access is required for this action.",
      });
    }

    req.admin = {
      adminId: admin._id,
      name: admin.name || "Administrator",
      email: admin.email || tokenEmail,
    };

    next();
  } catch (error) {
    console.error("Admin verification error:", error);

    res.status(500).json({
      success: false,
      message: "Administrator verification failed",
    });
  }
};

/** Shared `$and` query for the doctor lists (search + filters). */
const buildDoctorListQuery = (query = {}) => {
  const conditions = [{ role: { $regex: /^\s*doctor\s*$/i } }];

  const search = String(query.search || "").trim();

  if (search) {
    const pattern = { $regex: escapeRegex(search), $options: "i" };

    conditions.push({
      $or: [
        { name: pattern },
        { email: pattern },
        { department: pattern },
        { specialtyTitle: pattern },
        { clinic: pattern },
        { licenseNumber: pattern },
      ],
    });
  }

  const verification = String(query.verificationStatus || "")
    .trim()
    .toLowerCase();

  if (["pending", "approved", "rejected"].includes(verification)) {
    if (verification === "pending") {
      conditions.push({
        $or: [
          { verificationStatus: { $regex: /^\s*pending\s*$/i } },
          { verificationStatus: { $in: [null, ""] } },
          { verificationStatus: { $exists: false } },
        ],
      });
    } else {
      conditions.push({
        verificationStatus: {
          $regex: new RegExp(`^\\s*${verification}\\s*$`, "i"),
        },
      });
    }
  }

  const accountStatus = String(query.accountStatus || "")
    .trim()
    .toLowerCase();

  if (accountStatus === "suspended") {
    conditions.push({ accountStatus: { $regex: /^\s*suspended\s*$/i } });
  } else if (accountStatus === "active") {
    conditions.push({
      $or: [
        { accountStatus: { $regex: /^\s*active\s*$/i } },
        { accountStatus: { $in: [null, ""] } },
        { accountStatus: { $exists: false } },
      ],
    });
  }

  return { $and: conditions };
};

// ======================================
// GET ADMIN OVERVIEW
// GET /admin/overview
// ======================================

const getAdminOverview = async (req, res) => {
  try {
    const now = new Date();
    const firstOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const seriesStart = new Date(now.getFullYear(), now.getMonth() - 11, 1);

    const doctorRole = { role: { $regex: /^\s*doctor\s*$/i } };
    const successPaymentMatch = {
      $expr: {
        $in: [
          {
            $toLower: {
              $ifNull: ["$paymentStatus", { $ifNull: ["$status", ""] }],
            },
          },
          PAYMENT_SUCCESS_VALUES,
        ],
      },
    };
    const transactionDateExpr = {
      $convert: {
        input: {
          $ifNull: [
            "$paidAt",
            {
              $ifNull: [
                "$paymentDate",
                { $ifNull: ["$transactionDate", "$createdAt"] },
              ],
            },
          ],
        },
        to: "date",
        onError: null,
        onNull: null,
      },
    };

    // `Promise.allSettled` instead of `Promise.all`: if one pipeline fails,
    // the others must not become unhandled rejections that crash the process.
    const settled = await Promise.allSettled([
      userCollection.countDocuments({}),
      userCollection.countDocuments(doctorRole),
      userCollection.countDocuments({
        $and: [
          doctorRole,
          {
            $or: [
              { verificationStatus: { $regex: /^\s*pending\s*$/i } },
              { verificationStatus: { $in: [null, ""] } },
              { verificationStatus: { $exists: false } },
            ],
          },
        ],
      }),
      userCollection.countDocuments({
        $and: [
          doctorRole,
          {
            $or: [
              { verifiedSpecialist: true },
              {
                verificationStatus: {
                  $regex: /^\s*(approved|verified)\s*$/i,
                },
              },
            ],
          },
        ],
      }),
      // Revenue only counts successfully completed payments; pending, failed
      // and refunded records are excluded by the status match above.
      transactionsCollection
        .aggregate([
          // `$expr` is a query operator, so it has to run inside `$match` —
          // as a bare stage MongoDB rejects the whole pipeline.
          { $match: successPaymentMatch },
          {
            $group: {
              _id: { $toUpper: { $ifNull: ["$currency", "BDT"] } },
              total: { $sum: { $ifNull: ["$amount", 0] } },
              count: { $sum: 1 },
            },
          },
          { $sort: { total: -1 } },
        ])
        .toArray(),
      transactionsCollection
        .aggregate([
          { $match: successPaymentMatch },
          {
            $project: {
              amount: { $ifNull: ["$amount", 0] },
              date: transactionDateExpr,
            },
          },
          {
            $match: {
              date: { $ne: null, $gte: seriesStart },
            },
          },
          {
            $group: {
              _id: { $dateToString: { format: "%Y-%m", date: "$date" } },
              revenue: { $sum: "$amount" },
            },
          },
          { $sort: { _id: 1 } },
        ])
        .toArray(),
      appointmentsCollection
        .aggregate([
          {
            $group: {
              _id: {
                $toLower: { $ifNull: ["$status", "pending"] },
              },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
      appointmentsCollection
        .aggregate([
          {
            $project: {
              specialty: {
                $cond: [
                  {
                    $in: [{ $ifNull: ["$department", ""] }, ["", null]],
                  },
                  "Unspecified",
                  { $ifNull: ["$department", "Unspecified"] },
                ],
              },
            },
          },
          { $group: { _id: "$specialty", count: { $sum: 1 } } },
          { $sort: { count: -1, _id: 1 } },
          { $limit: 5 },
        ])
        .toArray(),
    ]);

    const failed = settled.find((entry) => entry.status === "rejected");

    if (failed) throw failed.reason;

    const [
      totalUsers,
      totalDoctors,
      pendingApplications,
      verifiedDoctors,
      revenueGroups,
      monthlyRevenueRaw,
      appointmentStatusRaw,
      topSpecialtiesRaw,
    ] = settled.map((entry) => entry.value);

    const revenueByCurrency = revenueGroups.map((group) => ({
      currency: group._id || "BDT",
      total: group.total,
      count: group.count,
    }));

    const primaryCurrency = revenueByCurrency[0] || {
      currency: "BDT",
      total: 0,
      count: 0,
    };

    // Twelve calendar months (oldest first) so the chart never relies on
    // fabricated values: months without successful payments stay at zero.
    const monthlyRevenue = [];

    for (let index = 0; index < 12; index += 1) {
      const monthDate = new Date(
        seriesStart.getFullYear(),
        seriesStart.getMonth() + index,
        1,
      );
      const key = `${monthDate.getFullYear()}-${String(
        monthDate.getMonth() + 1,
      ).padStart(2, "0")}`;
      const match = monthlyRevenueRaw.find((entry) => entry._id === key);

      monthlyRevenue.push({
        key,
        month: monthDate.toLocaleString("en-US", { month: "short" }),
        revenue: match ? match.revenue : 0,
      });
    }

    const statusCounts = {
      pending: 0,
      confirmed: 0,
      completed: 0,
      cancelled: 0,
    };
    let totalAppointments = 0;

    for (const entry of appointmentStatusRaw) {
      const status = normalizeAppointmentStatus(entry._id);
      statusCounts[status] = (statusCounts[status] || 0) + entry.count;
      totalAppointments += entry.count;
    }

    const appointmentStatus = Object.entries(statusCounts).map(
      ([status, count]) => ({ status, count }),
    );

    const topSpecialties = topSpecialtiesRaw.map((entry) => ({
      name: entry._id || "Unspecified",
      count: entry.count,
    }));

    const summary = {
      revenue: primaryCurrency.total,
      revenueCurrency: primaryCurrency.currency,
      revenueTransactions: primaryCurrency.count,
      revenueByCurrency,
      totalUsers,
      totalDoctors,
      pendingApplications,
      verifiedDoctors,
      totalAppointments,
      activeAppointments: statusCounts.pending + statusCounts.confirmed,
      completedAppointments: statusCounts.completed,
    };

    res.status(200).json({
      success: true,
      message: "Admin overview retrieved successfully",
      data: {
        summary,
        monthlyRevenue,
        appointmentStatus,
        topSpecialties,
        generatedAt: now.toISOString(),
      },
    });
  } catch (error) {
    console.error("Get admin overview error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve the platform overview",
    });
  }
};

// ======================================
// DOCTOR MANAGEMENT
// GET /admin/doctors, GET /admin/doctors/pending, GET /admin/doctors/:id
// ======================================

const getAdminDoctors = async (req, res) => {
  try {
    if (
      !validateFilter(
        res,
        req.query.verificationStatus,
        ["pending", "approved", "rejected"],
        "verificationStatus",
      ) ||
      !validateFilter(
        res,
        req.query.accountStatus,
        ["active", "suspended"],
        "accountStatus",
      )
    ) {
      return;
    }

    const { page, limit, skip } = parsePagination(req.query);
    const query = buildDoctorListQuery(req.query);

    const [doctors, total] = await Promise.all([
      userCollection
        .find(query)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),
      userCollection.countDocuments(query),
    ]);

    res.status(200).json({
      success: true,
      message: "Doctors retrieved successfully",
      data: {
        doctors: doctors.map(serializeAdminDoctor),
        pagination: buildPagination(total, page, limit),
      },
    });
  } catch (error) {
    console.error("Get admin doctors error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve doctors",
    });
  }
};

const getPendingDoctors = async (req, res) => {
  try {
    const { page, limit, skip } = parsePagination(req.query);
    const query = buildDoctorListQuery({
      ...req.query,
      verificationStatus: "pending",
      accountStatus: "",
    });

    // Oldest applications first so the review queue is fair.
    const [doctors, total] = await Promise.all([
      userCollection
        .find(query)
        .sort({ createdAt: 1 })
        .skip(skip)
        .limit(limit)
        .toArray(),
      userCollection.countDocuments(query),
    ]);

    res.status(200).json({
      success: true,
      message: "Pending doctor applications retrieved successfully",
      data: {
        doctors: doctors.map(serializeAdminDoctor),
        pagination: buildPagination(total, page, limit),
      },
    });
  } catch (error) {
    console.error("Get pending doctors error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve pending applications",
    });
  }
};

/** Resolves `:id` for doctor routes. Sends the error response and returns null on failure. */
const findDoctorById = async (req, res) => {
  const { id } = req.params;

  if (!isObjectIdString(id)) {
    res.status(400).json({
      success: false,
      message: "Invalid doctor ID",
    });
    return null;
  }

  const doctor = await userCollection.findOne({
    _id: { $in: objectIdVariants(id) },
  });

  if (
    !doctor ||
    String(doctor.role || "")
      .trim()
      .toLowerCase() !== "doctor"
  ) {
    res.status(404).json({
      success: false,
      message: "Doctor not found",
    });
    return null;
  }

  return doctor;
};

const getAdminDoctor = async (req, res) => {
  try {
    const doctor = await findDoctorById(req, res);

    if (!doctor) return;

    res.status(200).json({
      success: true,
      message: "Doctor retrieved successfully",
      data: { doctor: serializeAdminDoctor(doctor) },
    });
  } catch (error) {
    console.error("Get admin doctor error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve the doctor",
    });
  }
};

// ======================================
// APPROVE / REJECT APPLICATION
// PATCH /admin/doctors/:id/approve, PATCH /admin/doctors/:id/reject
// ======================================

const approveDoctorApplication = async (req, res) => {
  try {
    const doctor = await findDoctorById(req, res);

    if (!doctor) return;

    if (normalizeVerificationStatus(doctor.verificationStatus) === "approved") {
      return res.status(409).json({
        success: false,
        message: "This application is already approved",
      });
    }

    const now = new Date();

    const updated = await userCollection.findOneAndUpdate(
      { _id: doctor._id },
      {
        $set: {
          verificationStatus: "approved",
          verifiedSpecialist: true,
          reviewedAt: now,
          reviewedBy: req.admin.adminId,
          rejectionReason: null,
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    res.status(200).json({
      success: true,
      message: "Doctor application approved successfully",
      data: { doctor: serializeAdminDoctor(updated) },
    });
  } catch (error) {
    console.error("Approve doctor error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to approve the application",
    });
  }
};

const rejectDoctorApplication = async (req, res) => {
  try {
    const reason = String(req.body?.reason ?? "").trim();

    if (reason.length < 5) {
      return res.status(400).json({
        success: false,
        message: "A rejection reason is required (at least 5 characters).",
      });
    }

    const doctor = await findDoctorById(req, res);

    if (!doctor) return;

    if (normalizeVerificationStatus(doctor.verificationStatus) === "rejected") {
      return res.status(409).json({
        success: false,
        message: "This application has already been rejected",
      });
    }

    const now = new Date();

    const updated = await userCollection.findOneAndUpdate(
      { _id: doctor._id },
      {
        $set: {
          verificationStatus: "rejected",
          verifiedSpecialist: false,
          rejectionReason: reason,
          reviewedAt: now,
          reviewedBy: req.admin.adminId,
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    res.status(200).json({
      success: true,
      message: "Doctor application rejected",
      data: { doctor: serializeAdminDoctor(updated) },
    });
  } catch (error) {
    console.error("Reject doctor error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to reject the application",
    });
  }
};

// ======================================
// VERIFIED SPECIALIST BADGE
// PATCH /admin/doctors/:id/verification
// ======================================

const updateDoctorVerificationBadge = async (req, res) => {
  try {
    const { enabled } = req.body ?? {};

    if (typeof enabled !== "boolean") {
      return res.status(400).json({
        success: false,
        message: "A boolean `enabled` value is required",
      });
    }

    const doctor = await findDoctorById(req, res);

    if (!doctor) return;

    if (
      enabled &&
      normalizeVerificationStatus(doctor.verificationStatus) !== "approved"
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Only approved doctors can display the verified specialist badge",
      });
    }

    if ((doctor.verifiedSpecialist === true) === enabled) {
      return res.status(409).json({
        success: false,
        message: enabled
          ? "The verified specialist badge is already enabled"
          : "The verified specialist badge is already disabled",
      });
    }

    const now = new Date();

    const updated = await userCollection.findOneAndUpdate(
      { _id: doctor._id },
      {
        $set: {
          verifiedSpecialist: enabled,
          badgeReviewedAt: now,
          badgeReviewedBy: req.admin.adminId,
          updatedAt: now,
        },
      },
      { returnDocument: "after" },
    );

    res.status(200).json({
      success: true,
      message: enabled
        ? "Verified specialist badge enabled"
        : "Verified specialist badge disabled",
      data: { doctor: serializeAdminDoctor(updated) },
    });
  } catch (error) {
    console.error("Update verification badge error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to update the verification badge",
    });
  }
};

// ======================================
// SUSPEND / REACTIVATE DOCTOR
// PATCH /admin/doctors/:id/status
// ======================================

const updateDoctorAccountStatus = async (req, res) => {
  try {
    const status = String(req.body?.status ?? "")
      .trim()
      .toLowerCase();
    const reason = String(req.body?.reason ?? "").trim();

    if (!["active", "suspended"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Status must be either `active` or `suspended`",
      });
    }

    if (status === "suspended" && reason.length < 5) {
      return res.status(400).json({
        success: false,
        message: "A suspension reason is required (at least 5 characters).",
      });
    }

    const doctor = await findDoctorById(req, res);

    if (!doctor) return;

    const currentlySuspended = isDoctorSuspended(doctor);

    if ((status === "suspended") === currentlySuspended) {
      return res.status(409).json({
        success: false,
        message: currentlySuspended
          ? "This doctor account is already suspended"
          : "This doctor account is already active",
      });
    }

    const now = new Date();

    const update =
      status === "suspended"
        ? {
            $set: {
              accountStatus: "suspended",
              suspensionReason: reason,
              suspendedAt: now,
              suspendedBy: req.admin.adminId,
              updatedAt: now,
            },
          }
        : {
            $set: {
              accountStatus: "active",
              reactivatedAt: now,
              reactivatedBy: req.admin.adminId,
              suspensionReason: null,
              updatedAt: now,
            },
          };

    // Only the account flag changes: existing appointments and slots are
    // preserved so historical records stay intact.
    const updated = await userCollection.findOneAndUpdate(
      { _id: doctor._id },
      update,
      { returnDocument: "after" },
    );

    res.status(200).json({
      success: true,
      message:
        status === "suspended"
          ? "Doctor account suspended. Existing appointments are preserved."
          : "Doctor account reactivated",
      data: { doctor: serializeAdminDoctor(updated) },
    });
  } catch (error) {
    console.error("Update doctor status error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to update the doctor account status",
    });
  }
};

// ======================================
// USER ROLE MANAGEMENT
// GET /admin/users, PATCH /admin/users/:id/role
// ======================================

const buildUserListQuery = (query = {}) => {
  const conditions = [];

  const search = String(query.search || "").trim();

  if (search) {
    const pattern = { $regex: escapeRegex(search), $options: "i" };
    conditions.push({ $or: [{ name: pattern }, { email: pattern }] });
  }

  const role = String(query.role || "")
    .trim()
    .toLowerCase();

  if (ADMIN_ROLE_VALUES.includes(role)) {
    conditions.push({ role: { $regex: new RegExp(`^\\s*${role}\\s*$`, "i") } });
  }

  const accountStatus = String(query.accountStatus || "")
    .trim()
    .toLowerCase();

  if (accountStatus === "suspended") {
    conditions.push({ accountStatus: { $regex: /^\s*suspended\s*$/i } });
  } else if (accountStatus === "active") {
    conditions.push({
      $or: [
        { accountStatus: { $regex: /^\s*active\s*$/i } },
        { accountStatus: { $in: [null, ""] } },
        { accountStatus: { $exists: false } },
      ],
    });
  }

  return conditions.length ? { $and: conditions } : {};
};

/** Active (non-suspended) administrator accounts. */
const countActiveAdmins = () =>
  userCollection.countDocuments({
    $and: [
      { role: { $regex: /^\s*admin\s*$/i } },
      {
        $or: [
          { accountStatus: { $regex: /^\s*active\s*$/i } },
          { accountStatus: { $in: [null, ""] } },
          { accountStatus: { $exists: false } },
        ],
      },
    ],
  });

const getAdminUsers = async (req, res) => {
  try {
    if (
      !validateFilter(res, req.query.role, ADMIN_ROLE_VALUES, "role") ||
      !validateFilter(
        res,
        req.query.accountStatus,
        ["active", "suspended"],
        "accountStatus",
      )
    ) {
      return;
    }

    const { page, limit, skip } = parsePagination(req.query);
    const query = buildUserListQuery(req.query);

    const [users, total, adminCount] = await Promise.all([
      userCollection
        .find(query)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),
      userCollection.countDocuments(query),
      countActiveAdmins(),
    ]);

    res.status(200).json({
      success: true,
      message: "Users retrieved successfully",
      data: {
        users: users.map(serializeAdminUser),
        pagination: buildPagination(total, page, limit),
        adminCount,
      },
    });
  } catch (error) {
    console.error("Get admin users error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve users",
    });
  }
};

const updateUserRole = async (req, res) => {
  try {
    const role = String(req.body?.role ?? "")
      .trim()
      .toLowerCase();

    if (!ADMIN_ROLE_VALUES.includes(role)) {
      return res.status(400).json({
        success: false,
        message: "Role must be one of: admin, doctor, patient",
      });
    }

    const { id } = req.params;

    if (!isObjectIdString(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid user ID",
      });
    }

    const user = await userCollection.findOne({
      _id: { $in: objectIdVariants(id) },
    });

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User not found",
      });
    }

    const currentRole = String(user.role || "")
      .trim()
      .toLowerCase();

    if (currentRole === role) {
      return res.status(409).json({
        success: false,
        message: "This user already has that role",
      });
    }

    // Never lock the platform out of its own administration: the last active
    // administrator cannot be demoted.
    if (currentRole === "admin" && role !== "admin") {
      const adminCount = await countActiveAdmins();

      if (adminCount <= 1) {
        return res.status(409).json({
          success: false,
          message: "Cannot change the role of the last active administrator",
        });
      }
    }

    const now = new Date();

    const updated = await userCollection.findOneAndUpdate(
      { _id: user._id },
      { $set: { role, updatedAt: now } },
      { returnDocument: "after" },
    );

    res.status(200).json({
      success: true,
      message: `Role updated to ${role}`,
      data: { user: serializeAdminUser(updated) },
    });
  } catch (error) {
    console.error("Update user role error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to update the user role",
    });
  }
};

// ======================================
// APPOINTMENT OVERVIEW
// GET /admin/appointments
// ======================================

const APPOINTMENT_STATUS_VARIANTS = {
  pending: ["pending"],
  confirmed: ["confirmed"],
  completed: ["completed"],
  cancelled: ["cancelled", "canceled"],
};

/** Day string of an appointment whether `date` is stored as Date or string. */
const appointmentDayExpr = {
  $cond: [
    { $eq: [{ $type: "$date" }, "date"] },
    { $dateToString: { format: "%Y-%m-%d", date: "$date" } },
    { $ifNull: ["$date", ""] },
  ],
};

const buildAppointmentListQuery = (query = {}) => {
  const conditions = [];

  const search = String(query.search || "").trim();

  if (search) {
    const pattern = { $regex: escapeRegex(search), $options: "i" };

    conditions.push({
      $or: [
        { patientName: pattern },
        { doctorName: pattern },
        { department: pattern },
        { clinicName: pattern },
      ],
    });
  }

  const status = String(query.status || "")
    .trim()
    .toLowerCase();
  const statusVariants = APPOINTMENT_STATUS_VARIANTS[status];

  if (statusVariants) {
    conditions.push({
      $expr: {
        $in: [
          { $toLower: { $ifNull: ["$status", "pending"] } },
          statusVariants,
        ],
      },
    });
  }

  const from = isDateOnlyString(query.from) ? query.from : null;
  const to = isDateOnlyString(query.to) ? query.to : null;

  if (from || to) {
    const bounds = [{ $ne: [appointmentDayExpr, ""] }];

    if (from) bounds.push({ $gte: [appointmentDayExpr, from] });
    if (to) bounds.push({ $lte: [appointmentDayExpr, to] });

    conditions.push({ $expr: { $and: bounds } });
  }

  return conditions.length ? { $and: conditions } : {};
};

const getAdminAppointments = async (req, res) => {
  try {
    if (
      !validateFilter(
        res,
        req.query.status,
        Object.keys(APPOINTMENT_STATUS_VARIANTS),
        "status",
      ) ||
      !validateDateBound(res, req.query.from, "from") ||
      !validateDateBound(res, req.query.to, "to")
    ) {
      return;
    }

    const { page, limit, skip } = parsePagination(req.query, 10, 50);
    const query = buildAppointmentListQuery(req.query);

    const [docs, total, statusRaw] = await Promise.all([
      appointmentsCollection
        .find(query)
        .sort({ createdAt: -1, date: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),
      appointmentsCollection.countDocuments(query),
      appointmentsCollection
        .aggregate([
          {
            $group: {
              _id: { $toLower: { $ifNull: ["$status", "pending"] } },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
    ]);

    const counts = {
      all: 0,
      pending: 0,
      confirmed: 0,
      completed: 0,
      cancelled: 0,
    };

    for (const entry of statusRaw) {
      const status = normalizeAppointmentStatus(entry._id);
      counts[status] = (counts[status] || 0) + entry.count;
      counts.all += entry.count;
    }

    const appointments = await enrichAppointments(docs);

    res.status(200).json({
      success: true,
      message: "Appointments retrieved successfully",
      data: {
        appointments,
        counts,
        pagination: buildPagination(total, page, limit),
      },
    });
  } catch (error) {
    console.error("Get admin appointments error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve appointments",
    });
  }
};

// ======================================
// TRANSACTION AUDIT (read-only)
// GET /admin/transactions
// ======================================

const PAYMENT_STATUS_FILTERS = {
  success: PAYMENT_SUCCESS_VALUES,
  pending: PAYMENT_PENDING_VALUES,
  failed: PAYMENT_FAILED_VALUES,
  refunded: ["refunded", "refund"],
};

const buildTransactionListQuery = (query = {}) => {
  const conditions = [];

  const search = String(query.search || "").trim();

  if (search) {
    const pattern = { $regex: escapeRegex(search), $options: "i" };

    conditions.push({
      $or: [
        { transactionId: pattern },
        { tranId: pattern },
        { transactionID: pattern },
        { txId: pattern },
        { patientName: pattern },
        { payerName: pattern },
        { userName: pattern },
        { doctorName: pattern },
      ],
    });
  }

  const status = String(query.paymentStatus || query.status || "")
    .trim()
    .toLowerCase();
  const statusValues = PAYMENT_STATUS_FILTERS[status];

  if (statusValues) {
    conditions.push({
      $expr: {
        $in: [
          {
            $toLower: {
              $ifNull: ["$paymentStatus", { $ifNull: ["$status", ""] }],
            },
          },
          statusValues,
        ],
      },
    });
  }

  const provider = String(query.provider || "").trim();

  if (provider) {
    const pattern = { $regex: escapeRegex(provider), $options: "i" };

    conditions.push({
      $or: [
        { paymentMethod: pattern },
        { method: pattern },
        { gateway: pattern },
        { provider: pattern },
      ],
    });
  }

  const from = isDateOnlyString(query.from)
    ? `${query.from}T00:00:00.000Z`
    : null;
  const to = isDateOnlyString(query.to) ? `${query.to}T23:59:59.999Z` : null;

  if (from || to) {
    const dateExpr = {
      $convert: {
        input: {
          $ifNull: [
            "$paidAt",
            {
              $ifNull: [
                "$paymentDate",
                { $ifNull: ["$transactionDate", "$createdAt"] },
              ],
            },
          ],
        },
        to: "date",
        onError: null,
        onNull: null,
      },
    };

    const bounds = [{ $ne: [dateExpr, null] }];

    if (from) bounds.push({ $gte: [dateExpr, new Date(from)] });
    if (to) bounds.push({ $lte: [dateExpr, new Date(to)] });

    conditions.push({ $expr: { $and: bounds } });
  }

  return conditions.length ? { $and: conditions } : {};
};

/** Admin-facing transaction row: adds the payer (who actually paid). */
const serializeAdminTransaction = (doc, context) => {
  const base = serializeTransaction(doc, context);
  const payerUser = context.userMap.get(
    mapKey(doc.patientId ?? doc.userId ?? ""),
  );
  const payerName =
    doc.patientName ||
    doc.payerName ||
    doc.userName ||
    payerUser?.name ||
    "Unknown payer";
  const payerEmail =
    doc.patientEmail || doc.userEmail || payerUser?.email || null;

  return {
    ...base,
    payerName,
    payerEmail,
    provider: base.paymentMethod,
    date: base.paymentDate || base.createdAt,
  };
};

const enrichAdminTransactions = async (docs) => {
  if (!docs.length) return [];

  const context = await buildTransactionContext(docs);

  const payerIds = [
    ...new Set(
      docs
        .map((doc) => doc.patientId ?? doc.userId ?? null)
        .filter(
          (value) => value !== null && value !== undefined && value !== "",
        )
        .flatMap((value) => objectIdVariants(value)),
    ),
  ];

  const payerDocs = payerIds.length
    ? await userCollection
        .find({ _id: { $in: payerIds } })
        .project({ name: 1, email: 1 })
        .toArray()
    : [];

  context.userMap = new Map(
    payerDocs.map((payer) => [mapKey(payer._id), payer]),
  );

  return docs.map((doc) => serializeAdminTransaction(doc, context));
};

const getAdminTransactions = async (req, res) => {
  try {
    if (
      !validateFilter(
        res,
        req.query.paymentStatus ?? req.query.status,
        Object.keys(PAYMENT_STATUS_FILTERS),
        "paymentStatus",
      ) ||
      !validateDateBound(res, req.query.from, "from") ||
      !validateDateBound(res, req.query.to, "to")
    ) {
      return;
    }

    const { page, limit, skip } = parsePagination(req.query, 15, 50);
    const query = buildTransactionListQuery(req.query);

    const [docs, total] = await Promise.all([
      transactionsCollection
        .find(query)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .toArray(),
      transactionsCollection.countDocuments(query),
    ]);

    const transactions = await enrichAdminTransactions(docs);

    res.status(200).json({
      success: true,
      message: "Transactions retrieved successfully",
      data: {
        transactions,
        pagination: buildPagination(total, page, limit),
      },
    });
  } catch (error) {
    console.error("Get admin transactions error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve transactions",
    });
  }
};

// ======================================
// PUBLIC DOCTOR DIRECTORY / PROFILE HELPERS
// ======================================
//
// Slot availability, ratings and profile details are always derived from the
// real `consultationSlots` / `reviews` / `user` collections. Missing optional
// profile fields are returned empty so the UI can show an honest empty state
// instead of fabricated credentials, reviews or availability.

const PUBLIC_BOOKING_FIELD_LIMIT = 1000;

const getDhakaNow = () => {
  const now = new Date();
  const date = now.toLocaleDateString("en-CA", {
    timeZone: "Asia/Dhaka",
  });
  const time = now.toLocaleTimeString("en-GB", {
    timeZone: "Asia/Dhaka",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });

  return { date, time };
};

/** A slot is expired once its calendar day is past or its start time passed. */
const isSlotExpired = (slot, now = getDhakaNow()) => {
  const date = toDateOnlyString(slot?.date);

  if (!date) return true;
  if (date < now.date) return true;
  if (date > now.date) return false;

  const startTime = String(slot?.startTime || "").trim();

  return Boolean(startTime) && startTime <= now.time;
};

const normalizeSlotStatus = (value) =>
  String(value ?? "")
    .trim()
    .toLowerCase();

const toStringList = (value) => {
  if (value === null || value === undefined) return [];

  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (item && typeof item === "object") {
          return String(
            item.name ||
              item.title ||
              item.label ||
              item.degree ||
              item.value ||
              item.text ||
              "",
          ).trim();
        }
        return String(item ?? "").trim();
      })
      .filter(Boolean);
  }

  if (typeof value === "string") {
    return value
      .split(/\r?\n|,|;|\|/)
      .map((part) => part.trim())
      .filter(Boolean);
  }

  return [];
};

const toPlainText = (value) => {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value.trim();
  if (Array.isArray(value)) {
    return value
      .map((item) => toPlainText(item))
      .filter(Boolean)
      .join("\n");
  }
  if (typeof value === "object") {
    return String(
      value.text || value.content || value.description || "",
    ).trim();
  }
  return String(value).trim();
};

const toExperienceYears = (value) => {
  if (value === null || value === undefined || value === "") return null;

  const number =
    typeof value === "number"
      ? value
      : Number(String(value).match(/\d+(\.\d+)?/)?.[0]);

  return Number.isFinite(number) && number >= 0 ? number : null;
};

const getReviewRating = (doc) => {
  const rating = Number(doc?.rating ?? doc?.stars ?? doc?.score);

  return Number.isFinite(rating) && rating > 0 && rating <= 5 ? rating : null;
};

const getReviewComment = (doc) => {
  const raw =
    doc?.comment ??
    doc?.review ??
    doc?.text ??
    doc?.content ??
    doc?.feedback ??
    doc?.message ??
    "";

  return typeof raw === "string" ? raw.trim() : "";
};

// Valid review ratings are 1-5 (matching `getReviewRating`); anything else is
// ignored so malformed review documents cannot skew the Top Rated ordering or
// the doctor's average rating.
const publicReviewRatingValueExpression = {
  $convert: {
    input: {
      $ifNull: ["$rating", { $ifNull: ["$stars", "$score"] }],
    },
    to: "double",
    onError: null,
    onNull: null,
  },
};

const summarizeReviews = (docs = []) => {
  let sum = 0;
  let rated = 0;

  for (const doc of docs) {
    const rating = getReviewRating(doc);

    if (rating !== null) {
      sum += rating;
      rated += 1;
    }
  }

  return {
    rating: rated ? Math.round((sum / rated) * 10) / 10 : null,
    reviewCount: rated,
  };
};

/**
 * Single source of truth for doctor rating statistics: an aggregation over the
 * entire `reviews` collection (no document limit), grouped by the doctor id
 * stored as a lowercase hex string so ObjectId and string forms share a bucket.
 * Only valid 1-5 ratings contribute to the average and count, and the partial
 * unique index on `appointmentId` prevents duplicate reviews from ever being
 * counted twice.
 */
const buildDoctorReviewStats = async (doctorIds = []) => {
  const queryVariants = [
    ...new Map(
      doctorIds
        .flatMap((id) => objectIdVariants(id))
        .map((variant) => [mapKey(variant), variant]),
    ).values(),
  ];

  if (!queryVariants.length) return new Map();

  const validRatingCondition = {
    $and: [
      { $gte: [publicReviewRatingValueExpression, 1] },
      { $lte: [publicReviewRatingValueExpression, 5] },
    ],
  };

  const grouped = await reviewsCollection
    .aggregate([
      { $match: { doctorId: { $in: queryVariants } } },
      {
        $group: {
          _id: { $toLower: { $toString: "$doctorId" } },
          reviewCount: {
            $sum: { $cond: [validRatingCondition, 1, 0] },
          },
          ratingSum: {
            $sum: {
              $cond: [
                validRatingCondition,
                publicReviewRatingValueExpression,
                0,
              ],
            },
          },
        },
      },
    ])
    .toArray();

  return new Map(
    grouped.map((group) => [
      mapKey(group._id),
      {
        rating: group.reviewCount
          ? Math.round((group.ratingSum / group.reviewCount) * 10) / 10
          : null,
        reviewCount: group.reviewCount,
      },
    ]),
  );
};

const buildDoctorAvailabilityMap = async (doctorDocs = []) => {
  const ids = doctorDocs.map((doc) => String(doc._id));
  const queryVariants = ids.flatMap((id) => objectIdVariants(id));
  const availability = new Map();

  for (const id of ids) {
    availability.set(mapKey(id), {
      modes: [],
      nextAvailableSlot: null,
      availableSlotCount: 0,
    });
  }

  if (!queryVariants.length) return availability;

  const now = getDhakaNow();
  const slots = await slotsCollection
    .find({ doctorId: { $in: queryVariants } })
    .sort({ date: 1, startTime: 1 })
    .toArray();

  for (const slot of slots) {
    const entry = availability.get(mapKey(slot.doctorId));

    if (!entry) continue;

    const date = toDateOnlyString(slot.date);

    if (!date || date < now.date) continue;

    const mode = normalizeConsultationMode(slot.mode);

    if (mode && !entry.modes.includes(mode)) entry.modes.push(mode);

    if (isSlotExpired(slot, now)) continue;
    if (normalizeSlotStatus(slot.status) !== "available") continue;

    entry.availableSlotCount += 1;

    if (!entry.nextAvailableSlot) {
      entry.nextAvailableSlot = {
        id: String(slot._id),
        date,
        startTime: slot.startTime || "",
        endTime: slot.endTime || "",
        mode,
      };
    }
  }

  return availability;
};

const serializePublicDoctor = (doc, reviewStats, availability) => {
  const verificationStatus = normalizeVerificationStatus(
    doc.verificationStatus,
  );

  return {
    id: String(doc._id),
    name: doc.name || "Doctor",
    image: doc.image || null,
    specialty: doc.department || doc.specialtyTitle || "",
    specialtyTitle: doc.specialtyTitle || "",
    department: doc.department || "",
    clinic: doc.clinic || "",
    city: doc.city || "",
    consultationFee: doc.consultationFee || "",
    verificationStatus,
    verified:
      verificationStatus === "approved" || doc.verifiedSpecialist === true,
    verifiedSpecialist: doc.verifiedSpecialist === true,
    rating: reviewStats?.rating ?? null,
    reviewCount: reviewStats?.reviewCount ?? 0,
    consultationModes: availability?.modes ?? [],
    nextAvailableSlot: availability?.nextAvailableSlot ?? null,
    availableSlotCount: availability?.availableSlotCount ?? 0,
  };
};

const findPublicDoctorById = async (id) => {
  if (!isObjectIdString(id)) return null;

  return userCollection.findOne({
    _id: { $in: objectIdVariants(id) },
    role: { $regex: /^\s*doctor\s*$/i },
    $expr: {
      $ne: [
        { $toLower: { $ifNull: ["$accountStatus", "active"] } },
        "suspended",
      ],
    },
  });
};

const isDoctorApprovedForBooking = (doc) =>
  normalizeVerificationStatus(doc?.verificationStatus) === "approved" ||
  doc?.verifiedSpecialist === true;

// ======================================
// PUBLIC DOCTOR DIRECTORY
// GET /api/doctors/public
// ======================================
//
// Read-only listing used by the public website. Only active accounts whose
// verification is approved are ever returned; pending, rejected and suspended
// accounts are excluded.
//
// Supported query parameters (all optional, combined as a compound filter):
//   search      doctor name, department, specialty title, clinic or city
//   department  exact department name (case-insensitive)
//   location    city / location (alias: `city`, matches city or clinic)
//   minFee      minimum numeric consultation fee
//   maxFee      maximum numeric consultation fee
//   sort        `default` (name A-Z) or `rating` (Top Rated, average review
//               rating descending with unrated doctors last)
//   page        1-based page number (default 1)
//   limit       page size, 1-50 (default 50, so existing callers that do not
//               paginate keep receiving the full listing)
//
// Invalid values are ignored rather than failing the request. Pagination is
// done in MongoDB with `$skip` / `$limit` after all filters are applied, and
// `pagination` metadata (total, totalPages, ...) is returned with the page.

const DEFAULT_PUBLIC_DOCTORS_LIMIT = 50;
const MAX_PUBLIC_DOCTORS_LIMIT = 50;

const parseNonNegativeNumber = (value) => {
  if (value === undefined || value === null) return null;

  const raw = String(value).trim();

  if (!raw || !/^\d+(\.\d+)?$/.test(raw)) return null;

  const number = Number(raw);

  return Number.isFinite(number) && number >= 0 ? number : null;
};

const parsePositiveInteger = (value, fallback) => {
  if (value === undefined || value === null) return fallback;

  const raw = String(value).trim();

  if (!/^\d+$/.test(raw)) return fallback;

  const number = Number.parseInt(raw, 10);

  return Number.isSafeInteger(number) && number >= 1 ? number : fallback;
};

// Consultation fees are stored as strings on doctor profiles (for example
// "500" or "৳1,000"). Strip separators/currency symbols and convert to a
// number so MongoDB can compare fees numerically; unparseable fees become
// null and are excluded whenever a fee filter is active.
const publicDoctorFeeTextExpression = {
  $trim: {
    input: { $toString: { $ifNull: ["$consultationFee", ""] } },
  },
};

const stripFeeCharacters = (input, characters) =>
  characters.reduce(
    (expression, character) => ({
      $replaceAll: {
        input: expression,
        find: character,
        replacement: "",
      },
    }),
    input,
  );

const publicDoctorFeeExpression = {
  $convert: {
    input: stripFeeCharacters(publicDoctorFeeTextExpression, [
      ",",
      " ",
      "৳",
      "Tk",
      "tk",
      "BDT",
      "bdt",
    ]),
    to: "double",
    onError: null,
    onNull: null,
  },
};

app.get(["/api/doctors/public", "/doctors/public"], async (req, res) => {
  try {
    const search = String(req.query.search || "").trim();
    const location = String(req.query.location || req.query.city || "").trim();
    const department = String(req.query.department || "").trim();
    const minFee = parseNonNegativeNumber(req.query.minFee);
    const maxFee = parseNonNegativeNumber(req.query.maxFee);
    const sort = String(req.query.sort || "")
      .trim()
      .toLowerCase();
    const topRated = ["rating", "top-rated", "toprated", "top_rated"].includes(
      sort,
    );
    const page = parsePositiveInteger(req.query.page, 1);
    const requestedLimit = parsePositiveInteger(
      req.query.limit,
      DEFAULT_PUBLIC_DOCTORS_LIMIT,
    );
    const limit = Math.min(requestedLimit, MAX_PUBLIC_DOCTORS_LIMIT);

    const conditions = [
      { role: { $regex: /^\s*doctor\s*$/i } },
      {
        verificationStatus: { $regex: /^\s*(approved|verified|active)\s*$/i },
      },
      {
        $expr: {
          $ne: [
            { $toLower: { $ifNull: ["$accountStatus", "active"] } },
            "suspended",
          ],
        },
      },
    ];

    if (search) {
      const pattern = { $regex: escapeRegex(search), $options: "i" };

      conditions.push({
        $or: [
          { name: pattern },
          { department: pattern },
          { specialtyTitle: pattern },
          { clinic: pattern },
          { city: pattern },
        ],
      });
    }

    if (location) {
      const locationPattern = { $regex: escapeRegex(location), $options: "i" };

      conditions.push({
        $or: [{ city: locationPattern }, { clinic: locationPattern }],
      });
    }

    if (department) {
      conditions.push({
        department: {
          $regex: new RegExp(`^\\s*${escapeRegex(department)}\\s*$`, "i"),
        },
      });
    }

    const pipeline = [{ $match: { $and: conditions } }];

    if (minFee !== null || maxFee !== null) {
      const feeRange = {};

      if (minFee !== null) feeRange.$gte = minFee;
      if (maxFee !== null) feeRange.$lte = maxFee;

      pipeline.push(
        { $addFields: { publicFee: publicDoctorFeeExpression } },
        { $match: { publicFee: feeRange } },
      );
    }

    if (topRated) {
      pipeline.push(
        {
          $lookup: {
            from: "reviews",
            let: {
              doctorObjectId: "$_id",
              doctorIdString: { $toString: "$_id" },
            },
            pipeline: [
              {
                $match: {
                  $expr: {
                    $or: [
                      { $eq: ["$doctorId", "$$doctorObjectId"] },
                      { $eq: ["$doctorId", "$$doctorIdString"] },
                      {
                        $eq: [{ $toString: "$doctorId" }, "$$doctorIdString"],
                      },
                    ],
                  },
                },
              },
              {
                $project: {
                  _id: 0,
                  ratingValue: publicReviewRatingValueExpression,
                },
              },
            ],
            as: "publicRatingDocs",
          },
        },
        {
          $addFields: {
            publicValidRatings: {
              $filter: {
                input: "$publicRatingDocs",
                as: "review",
                cond: {
                  $and: [
                    { $ne: ["$$review.ratingValue", null] },
                    { $gte: ["$$review.ratingValue", 1] },
                    { $lte: ["$$review.ratingValue", 5] },
                  ],
                },
              },
            },
          },
        },
        {
          $addFields: {
            publicReviewCount: { $size: "$publicValidRatings" },
            publicAverageRating: {
              $avg: {
                $map: {
                  input: "$publicValidRatings",
                  as: "validReview",
                  in: "$$validReview.ratingValue",
                },
              },
            },
          },
        },
      );
    }

    const sortStage = topRated
      ? {
          $sort: {
            publicAverageRating: -1,
            publicReviewCount: -1,
            name: 1,
            _id: 1,
          },
        }
      : { $sort: { name: 1, _id: 1 } };

    pipeline.push({
      $facet: {
        metadata: [{ $count: "total" }],
        doctors: [
          sortStage,
          { $skip: (page - 1) * limit },
          { $limit: limit },
          {
            $project: {
              name: 1,
              image: 1,
              department: 1,
              specialtyTitle: 1,
              clinic: 1,
              city: 1,
              consultationFee: 1,
              verificationStatus: 1,
              verifiedSpecialist: 1,
            },
          },
        ],
      },
    });

    const [result] = await userCollection.aggregate(pipeline).toArray();
    const total = result?.metadata?.[0]?.total ?? 0;
    const doctors = result?.doctors ?? [];
    const totalPages = total > 0 ? Math.ceil(total / limit) : 0;

    const [reviewStatsMap, availabilityMap] = await Promise.all([
      buildDoctorReviewStats(doctors.map((doc) => String(doc._id))),
      buildDoctorAvailabilityMap(doctors),
    ]);

    const serializeCard = (doc) => {
      const base = serializePublicDoctor(
        doc,
        reviewStatsMap.get(mapKey(doc._id)),
        availabilityMap.get(mapKey(doc._id)),
      );
      const { verified, ...card } = base;

      return card;
    };

    res.status(200).json({
      success: true,
      message: "Doctors retrieved successfully",
      data: {
        doctors: doctors.map(serializeCard),
        pagination: {
          page,
          limit,
          total,
          totalPages,
          hasNextPage: page < totalPages,
          hasPreviousPage: page > 1,
        },
      },
    });
  } catch (error) {
    console.error("Get public doctors error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve doctors",
    });
  }
});

// ======================================
// PUBLIC DOCTOR PROFILE & AVAILABILITY
// GET /api/doctors/public/:id
// GET /api/doctors/public/:id/slots
// ======================================
//
// Visitor-facing specialist details. Only non-suspended doctors are returned,
// and every optional field is read from the doctor's real profile document
// (empty when the specialist has not filled it in yet).

const serializePublicDoctorDetail = (
  doc,
  reviewDocs = [],
  reviewSummary = null,
) => {
  const verificationStatus = normalizeVerificationStatus(
    doc.verificationStatus,
  );
  const department = doc.department || "";
  const specialtyTitle = doc.specialtyTitle || "";
  const stats = reviewSummary ?? summarizeReviews(reviewDocs);

  return {
    id: String(doc._id),
    name: doc.name || "Doctor",
    image: doc.image || null,
    specialty: department || specialtyTitle || "",
    specialtyTitle,
    department,
    clinic: doc.clinic || "",
    hospitalAffiliation:
      doc.hospitalAffiliation || doc.hospital || doc.clinic || "",
    city: doc.city || "",
    consultationFee: doc.consultationFee || "",
    verificationStatus,
    verified:
      verificationStatus === "approved" || doc.verifiedSpecialist === true,
    verifiedSpecialist: doc.verifiedSpecialist === true,
    registrationNumber: String(
      doc.licenseNumber ||
        doc.medicalRegistrationNumber ||
        doc.registrationNumber ||
        "",
    ).trim(),
    experienceYears: toExperienceYears(
      doc.experienceYears ?? doc.yearsOfExperience ?? doc.experience,
    ),
    languages: toStringList(doc.languages ?? doc.spokenLanguages),
    biography: toPlainText(doc.biography ?? doc.bio ?? doc.about),
    clinicalExpertise: toStringList(doc.clinicalExpertise ?? doc.expertise),
    areasOfSpecialization: toStringList(
      doc.areasOfSpecialization ??
        doc.specializations ??
        doc.areaOfSpecialization,
    ),
    qualifications: toStringList(
      doc.qualifications ?? doc.medicalQualifications ?? doc.education,
    ),
    certifications: toStringList(
      doc.certifications ?? doc.certificates ?? doc.boardCertifications,
    ),
    rating: stats.rating,
    reviewCount: stats.reviewCount,
  };
};

/** Resolves reviewer display names from the trusted `user` collection (no patient email is stored on reviews). */
const buildReviewerNameMap = async (reviewDocs = []) => {
  const variants = [
    ...new Map(
      reviewDocs
        .flatMap((doc) =>
          doc.patientId !== null && doc.patientId !== undefined
            ? objectIdVariants(doc.patientId)
            : [],
        )
        .map((variant) => [mapKey(variant), variant]),
    ).values(),
  ];

  if (!variants.length) return new Map();

  const users = await userCollection
    .find({ _id: { $in: variants } })
    .project({ name: 1 })
    .toArray();

  return new Map(
    users.map((doc) => [
      mapKey(doc._id),
      String(doc.name || "").trim() || "Patient",
    ]),
  );
};

const serializePublicReview = (doc, reviewerNames = new Map()) => ({
  id: String(doc._id),
  reviewerName:
    reviewerNames.get(mapKey(doc.patientId)) ||
    String(
      doc.patientName ||
        doc.reviewerName ||
        doc.authorName ||
        doc.name ||
        "Patient",
    ).trim() ||
    "Patient",
  rating: getReviewRating(doc),
  comment: getReviewComment(doc),
  createdAt: toIsoString(doc.createdAt ?? doc.date ?? doc.reviewedAt),
});

const getPublicDoctorReviews = async (doctorId) =>
  reviewsCollection
    .find({ doctorId: { $in: objectIdVariants(doctorId) } })
    .sort({ createdAt: -1 })
    .limit(100)
    .toArray();

app.get(
  ["/api/doctors/public/:id/slots", "/doctors/public/:id/slots"],
  async (req, res) => {
    try {
      const doctor = await findPublicDoctorById(req.params.id);

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found",
        });
      }

      const now = getDhakaNow();
      const fallbackFee = toNumber(doctor.consultationFee, 0);
      const slots = await slotsCollection
        .find({ doctorId: { $in: objectIdVariants(doctor._id) } })
        .sort({ date: 1, startTime: 1 })
        .toArray();
      const publicSlots = slots
        .map((slot) => {
          const statusRaw = String(slot.status ?? "")
            .trim()
            .toLowerCase();
          const expired = isSlotExpired(slot, now);
          const status =
            statusRaw === "booked"
              ? "Booked"
              : expired
                ? "Expired"
                : statusRaw === "available"
                  ? "Available"
                  : "Unavailable";

          return {
            id: String(slot._id),
            doctorId: String(slot.doctorId ?? doctor._id),
            date: toDateOnlyString(slot.date),
            startTime: slot.startTime || "",
            endTime: slot.endTime || "",
            mode: normalizeConsultationMode(slot.mode),
            fee: toNumber(slot.fee, fallbackFee),
            status,
            isExpired: expired,
            isBookable: status === "Available",
          };
        })
        .filter((slot) => slot.date)
        .sort((a, b) =>
          `${a.date}T${a.startTime}`.localeCompare(`${b.date}T${b.startTime}`),
        );

      res.status(200).json({
        success: true,
        message: "Doctor consultation slots retrieved successfully",
        data: {
          doctorId: String(doctor._id),
          slots: publicSlots,
        },
      });
    } catch (error) {
      console.error("Get public doctor slots error:", error);

      res.status(500).json({
        success: false,
        message: "Failed to retrieve doctor consultation slots",
      });
    }
  },
);

app.get(
  ["/api/doctors/public/:id", "/doctors/public/:id"],
  async (req, res) => {
    try {
      const doctor = await findPublicDoctorById(req.params.id);

      if (!doctor) {
        return res.status(404).json({
          success: false,
          message: "Doctor not found",
        });
      }

      const [reviewDocs, statsMap] = await Promise.all([
        getPublicDoctorReviews(doctor._id),
        buildDoctorReviewStats([doctor._id]),
      ]);
      const doctorDetail = serializePublicDoctorDetail(
        doctor,
        reviewDocs,
        statsMap.get(mapKey(doctor._id)) ?? { rating: null, reviewCount: 0 },
      );
      const reviewerNames = await buildReviewerNameMap(reviewDocs);
      const reviews = reviewDocs
        .filter((doc) => getReviewComment(doc))
        .map((doc) => serializePublicReview(doc, reviewerNames));

      res.status(200).json({
        success: true,
        message: "Doctor profile retrieved successfully",
        data: {
          doctor: doctorDetail,
          reviews,
        },
      });
    } catch (error) {
      console.error("Get public doctor profile error:", error);

      res.status(500).json({
        success: false,
        message: "Failed to retrieve doctor profile",
      });
    }
  },
);

// ======================================
// FEATURED MEDICAL SPECIALISTS
// GET /api/featured-doctors
// ======================================
//
// Homepage "Featured Medical Specialists" section: approved, verified doctors
// (capped at six). Ratings and review counts come from the real `reviews`
// collection through the same helpers the public doctor directory uses, so
// the list always follows the latest reviews and the latest admin
// verification decisions. Ordering: doctors with a valid patient rating come
// first (average rating descending, then total review count descending),
// followed by unrated doctors alphabetically. `rating` stays `null` for
// doctors without a valid patient rating so the UI never shows invented data.

const FEATURED_DOCTOR_LIMIT = 6;

const serializeFeaturedDoctor = (doc, reviewStats) => ({
  ...serializePublicDoctor(doc, reviewStats, null),
  hospitalAffiliation:
    doc.hospitalAffiliation || doc.hospital || doc.clinic || "",
  experienceYears: toExperienceYears(
    doc.experienceYears ?? doc.yearsOfExperience ?? doc.experience,
  ),
});

app.get(["/api/featured-doctors", "/featured-doctors"], async (req, res) => {
  try {
    // Same eligibility filter as the public directory / departments count:
    // active (non-suspended) doctors whose verification is approved.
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
        ],
      })
      .project({
        name: 1,
        image: 1,
        department: 1,
        specialtyTitle: 1,
        clinic: 1,
        hospitalAffiliation: 1,
        hospital: 1,
        city: 1,
        consultationFee: 1,
        verificationStatus: 1,
        verifiedSpecialist: 1,
        experienceYears: 1,
        yearsOfExperience: 1,
        experience: 1,
      })
      .toArray();

    const reviewStatsMap = await buildDoctorReviewStats(
      doctors.map((doc) => String(doc._id)),
    );

    const featured = doctors
      .map((doc) => ({
        doc,
        // `rating` stays null when a doctor has no valid patient rating.
        stats: reviewStatsMap.get(mapKey(doc._id)) ?? {
          rating: null,
          reviewCount: 0,
        },
      }))
      .sort((a, b) => {
        const aRated = a.stats.rating !== null;
        const bRated = b.stats.rating !== null;

        if (aRated && bRated) {
          return (
            b.stats.rating - a.stats.rating ||
            b.stats.reviewCount - a.stats.reviewCount
          );
        }

        if (aRated !== bRated) return aRated ? -1 : 1;

        return String(a.doc.name || "").localeCompare(String(b.doc.name || ""));
      })
      .slice(0, FEATURED_DOCTOR_LIMIT)
      .map(({ doc, stats }) => serializeFeaturedDoctor(doc, stats));

    res.status(200).json({
      success: true,
      message: "Featured doctors retrieved successfully",
      data: {
        doctors: featured,
      },
    });
  } catch (error) {
    console.error("Get featured doctors error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve featured doctors",
    });
  }
});

// ======================================
// PUBLIC PLATFORM STATS
// GET /api/public/stats
// ======================================
//
// Real aggregate numbers shown by the homepage banner's "Trust Metrics" tab.
// Everything is computed from the live `user`, `appointments` and `reviews`
// collections. Values that cannot be computed yet (for example patient
// satisfaction before the first review) are returned as `null` so the UI can
// show a fallback instead of an invented number.

app.get(["/api/public/stats", "/public/stats"], async (req, res) => {
  try {
    const verifiedDoctorMatch = {
      role: { $regex: /^\s*doctor\s*$/i },
      verificationStatus: { $regex: /^\s*(approved|verified|active)\s*$/i },
      $expr: {
        $ne: [
          { $toLower: { $ifNull: ["$accountStatus", "active"] } },
          "suspended",
        ],
      },
    };

    // Registered patients are real `role: patient` accounts in the `user`
    // collection. Suspended accounts are excluded, matching the active-account
    // rule used for verified doctors above.
    const registeredPatientMatch = {
      role: { $regex: /^\s*patient\s*$/i },
      $expr: {
        $ne: [
          { $toLower: { $ifNull: ["$accountStatus", "active"] } },
          "suspended",
        ],
      },
    };

    const [
      doctorDepartmentRows,
      registeredPatients,
      reviewDocs,
      appointmentStatusRows,
      doubleBookedRows,
    ] = await Promise.all([
      userCollection
        .aggregate([
          { $match: verifiedDoctorMatch },
          {
            $project: {
              department: {
                $trim: { input: { $ifNull: ["$department", ""] } },
              },
            },
          },
          {
            $group: {
              _id: { $toLower: "$department" },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
      userCollection.countDocuments(registeredPatientMatch),
      reviewsCollection
        .find({})
        .project({ rating: 1, stars: 1, score: 1 })
        .toArray(),
      appointmentsCollection
        .aggregate([
          {
            $group: {
              _id: {
                $toLower: { $trim: { input: { $ifNull: ["$status", ""] } } },
              },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
      appointmentsCollection
        .aggregate([
          { $match: { bookingActive: true } },
          { $group: { _id: "$slotId", count: { $sum: 1 } } },
          { $match: { count: { $gt: 1 } } },
          { $count: "slots" },
        ])
        .toArray(),
    ]);

    const verifiedDoctors = doctorDepartmentRows.reduce(
      (total, row) => total + row.count,
      0,
    );
    const departments = doctorDepartmentRows.filter(
      (row) => String(row._id || "").trim() !== "",
    ).length;

    // Reuse the same rating parser as the doctor cards so the banner matches
    // the ratings shown on doctor listings.
    let ratingSum = 0;
    let ratedReviews = 0;

    for (const doc of reviewDocs) {
      const rating = getReviewRating(doc);

      if (rating === null) continue;

      ratingSum += rating;
      ratedReviews += 1;
    }

    const averageRating = ratedReviews
      ? Math.round((ratingSum / ratedReviews) * 10) / 10
      : null;
    const satisfactionRate =
      averageRating !== null
        ? Math.round((averageRating / 5) * 1000) / 10
        : null;

    const totalAppointments = appointmentStatusRows.reduce(
      (total, row) => total + row.count,
      0,
    );
    const completedConsultations = appointmentStatusRows
      .filter((row) =>
        ["completed", "complete"].includes(String(row._id || "")),
      )
      .reduce((total, row) => total + row.count, 0);
    const activeBookings = await appointmentsCollection.countDocuments({
      bookingActive: true,
    });
    const doubleBookedSlots = doubleBookedRows[0]?.slots ?? 0;
    const doubleBookedRate = activeBookings
      ? Math.round((doubleBookedSlots / activeBookings) * 1000) / 10
      : 0;

    res.status(200).json({
      success: true,
      message: "Public platform stats retrieved successfully",
      data: {
        stats: {
          verifiedDoctors,
          registeredPatients,
          departments,
          totalAppointments,
          completedConsultations,
          completedAppointments: completedConsultations,
          averageRating,
          reviewCount: reviewDocs.length,
          satisfactionRate,
          activeBookings,
          doubleBookedSlots,
          doubleBookedRate,
        },
      },
    });
  } catch (error) {
    console.error("Get public platform stats error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve public platform stats",
    });
  }
});

// ======================================
// PUBLIC DEPARTMENTS DIRECTORY
// GET /api/departments
// ======================================
//
// Read-only listing of CareSync's medical departments with the real number of
// verified doctors in each one. Counts are grouped in MongoDB from the `user`
// collection and only include active doctor accounts whose `verificationStatus`
// is approved/verified; pending, rejected and suspended accounts are excluded.
// Every department is returned (including zero-doctor departments) so the
// website can render accurate empty states. `cities` lists the distinct cities
// of verified doctors for the Find Specialists location filter.

const PUBLIC_DEPARTMENTS = [
  "Cardiology",
  "Dermatology",
  "General Medicine",
  "Neurology",
  "Orthopedics",
  "Pediatrics",
  "Gynecology",
  "Psychiatry",
  "Ophthalmology",
  "Dentistry",
];

const toDepartmentSlug = (name) =>
  String(name || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

app.get(["/api/departments", "/departments"], async (req, res) => {
  try {
    const verifiedDoctorMatch = {
      role: { $regex: /^\s*doctor\s*$/i },
      verificationStatus: { $regex: /^\s*(approved|verified)\s*$/i },
      $expr: {
        $ne: [
          { $toLower: { $ifNull: ["$accountStatus", "active"] } },
          "suspended",
        ],
      },
    };

    const [rows, cityRows] = await Promise.all([
      userCollection
        .aggregate([
          { $match: verifiedDoctorMatch },
          {
            $project: {
              department: {
                $trim: { input: { $ifNull: ["$department", ""] } },
              },
            },
          },
          { $match: { department: { $ne: "" } } },
          {
            $group: {
              _id: { $toLower: "$department" },
              verifiedDoctors: { $sum: 1 },
              department: { $first: "$department" },
            },
          },
        ])
        .toArray(),
      // Distinct cities of verified doctors, used by the searchable location
      // filter on the Find Specialists page.
      userCollection
        .aggregate([
          { $match: verifiedDoctorMatch },
          {
            $project: {
              city: {
                $trim: {
                  input: { $toString: { $ifNull: ["$city", ""] } },
                },
              },
            },
          },
          { $match: { city: { $ne: "" } } },
          {
            $group: {
              _id: { $toLower: "$city" },
              city: { $first: "$city" },
            },
          },
          { $sort: { city: 1 } },
        ])
        .toArray(),
    ]);

    const cities = cityRows.map((row) => row.city).filter(Boolean);

    const countsByDepartment = new Map(
      rows.map((row) => [
        String(row._id || "").toLowerCase(),
        { name: row.department, count: row.verifiedDoctors },
      ]),
    );

    const knownKeys = new Set(
      PUBLIC_DEPARTMENTS.map((name) => name.toLowerCase()),
    );
    const departments = PUBLIC_DEPARTMENTS.map((name) => ({
      name,
      slug: toDepartmentSlug(name),
      verifiedDoctors: countsByDepartment.get(name.toLowerCase())?.count ?? 0,
    }));

    // Any other department stored on a verified doctor's profile is still
    // surfaced so the directory never hides real specialists.
    const extras = rows
      .filter((row) => !knownKeys.has(String(row._id || "").toLowerCase()))
      .map((row) => ({
        name: String(row.department || "").trim(),
        slug: toDepartmentSlug(row.department),
        verifiedDoctors: row.verifiedDoctors,
      }))
      .filter((department) => department.name)
      .sort((a, b) => a.name.localeCompare(b.name));

    departments.push(...extras);

    res.status(200).json({
      success: true,
      message: "Departments retrieved successfully",
      data: {
        departments,
        totalVerifiedDoctors: departments.reduce(
          (total, department) => total + department.verifiedDoctors,
          0,
        ),
        cities,
      },
    });
  } catch (error) {
    console.error("Get departments error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve departments",
    });
  }
});

// ======================================
// ADMIN ROUTES
// ======================================

app.get(
  ["/api/admin/overview", "/admin/overview"],
  verifyAdmin,
  getAdminOverview,
);

app.get(["/api/admin/doctors", "/admin/doctors"], verifyAdmin, getAdminDoctors);

app.get(
  ["/api/admin/doctors/pending", "/admin/doctors/pending"],
  verifyAdmin,
  getPendingDoctors,
);

app.get(
  ["/api/admin/doctors/:id", "/admin/doctors/:id"],
  verifyAdmin,
  getAdminDoctor,
);

app.patch(
  ["/api/admin/doctors/:id/approve", "/admin/doctors/:id/approve"],
  verifyAdmin,
  approveDoctorApplication,
);

app.patch(
  ["/api/admin/doctors/:id/reject", "/admin/doctors/:id/reject"],
  verifyAdmin,
  rejectDoctorApplication,
);

app.patch(
  ["/api/admin/doctors/:id/verification", "/admin/doctors/:id/verification"],
  verifyAdmin,
  updateDoctorVerificationBadge,
);

app.patch(
  ["/api/admin/doctors/:id/status", "/admin/doctors/:id/status"],
  verifyAdmin,
  updateDoctorAccountStatus,
);

app.get(["/api/admin/users", "/admin/users"], verifyAdmin, getAdminUsers);

app.patch(
  ["/api/admin/users/:id/role", "/admin/users/:id/role"],
  verifyAdmin,
  updateUserRole,
);

app.get(
  ["/api/admin/appointments", "/admin/appointments"],
  verifyAdmin,
  getAdminAppointments,
);

app.get(
  ["/api/admin/transactions", "/admin/transactions"],
  verifyAdmin,
  getAdminTransactions,
);

// ======================================
// PROFILE SETTINGS (own record only)
// ======================================
//
// Every signed-in role may read and update only their own `user` record. The
// account identity fields (`role`, `email`, `verificationStatus`, ...) can
// never be changed here — only whitelisted profile fields are written.

const PROFILE_PHONE_PATTERN = /^[+0-9][0-9\s\-()]{5,29}$/;
const PROFILE_NAME_MIN = 2;
const PROFILE_NAME_MAX = 80;
const PROFILE_BIO_MAX = 500;
const PROFILE_IMAGE_MAX = 2048;

const normalizeProfileRole = (value) => {
  const role = String(value || "")
    .trim()
    .toLowerCase();

  return ["admin", "doctor", "patient"].includes(role) ? role : "patient";
};

const serializeProfile = (doc) => ({
  id: String(doc._id),
  name: doc.name || "",
  email: doc.email || "",
  role: normalizeProfileRole(doc.role),
  image: doc.image || null,
  phone: doc.phone || "",
  bio: doc.bio || "",
  department: doc.department || "",
  specialtyTitle: doc.specialtyTitle || "",
  clinic: doc.clinic || "",
  city: doc.city || "",
  consultationFee:
    doc.consultationFee !== null && doc.consultationFee !== undefined
      ? String(doc.consultationFee)
      : "",
  licenseNumber: doc.licenseNumber || "",
  verificationStatus: doc.verificationStatus || null,
  createdAt: toIsoString(doc.createdAt),
  updatedAt: toIsoString(doc.updatedAt),
});

const getMyProfile = async (req, res) => {
  res.status(200).json({
    success: true,
    message: "Profile retrieved successfully",
    data: { profile: serializeProfile(req.authUser) },
  });
};

const updateMyProfile = async (req, res) => {
  try {
    const current = req.authUser;
    const currentRole = normalizeProfileRole(current.role);
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const updates = {};

    // Role and email are identity fields and are never editable from here.
    if (
      Object.hasOwn(body, "role") &&
      normalizeProfileRole(body.role) !== currentRole
    ) {
      return res.status(400).json({
        success: false,
        message: "Role cannot be changed from profile settings",
      });
    }

    if (
      Object.hasOwn(body, "email") &&
      body.email !== null &&
      body.email !== undefined &&
      normalizeEmail(body.email) !== normalizeEmail(current.email)
    ) {
      return res.status(400).json({
        success: false,
        message: "Email cannot be changed from profile settings",
      });
    }

    if (Object.hasOwn(body, "name")) {
      if (typeof body.name !== "string") {
        return res.status(400).json({
          success: false,
          message: "Full name must be text",
        });
      }

      const name = body.name.trim().replace(/\s+/g, " ");

      if (name.length < PROFILE_NAME_MIN || name.length > PROFILE_NAME_MAX) {
        return res.status(400).json({
          success: false,
          message: `Full name must be between ${PROFILE_NAME_MIN} and ${PROFILE_NAME_MAX} characters`,
        });
      }

      updates.name = name;
    }

    if (Object.hasOwn(body, "phone")) {
      if (typeof body.phone !== "string") {
        return res.status(400).json({
          success: false,
          message: "Phone number must be text",
        });
      }

      const phone = body.phone.trim();

      if (phone && !PROFILE_PHONE_PATTERN.test(phone)) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid phone number",
        });
      }

      updates.phone = phone;
    }

    if (Object.hasOwn(body, "bio")) {
      if (typeof body.bio !== "string") {
        return res.status(400).json({
          success: false,
          message: "Bio must be text",
        });
      }

      const bio = body.bio.trim();

      if (bio.length > PROFILE_BIO_MAX) {
        return res.status(400).json({
          success: false,
          message: `Bio must be at most ${PROFILE_BIO_MAX} characters`,
        });
      }

      updates.bio = bio;
    }

    if (Object.hasOwn(body, "image")) {
      const rawImage = body.image;

      if (rawImage === null || rawImage === undefined || rawImage === "") {
        updates.image = null;
      } else {
        if (typeof rawImage !== "string") {
          return res.status(400).json({
            success: false,
            message: "Avatar image URL must be text",
          });
        }

        const image = rawImage.trim();

        if (!image) {
          updates.image = null;
        } else {
          let parsedImage = null;

          try {
            parsedImage = new URL(image);
          } catch {
            parsedImage = null;
          }

          if (
            !parsedImage ||
            !["http:", "https:"].includes(parsedImage.protocol)
          ) {
            return res.status(400).json({
              success: false,
              message:
                "Enter a valid image URL starting with http:// or https://",
            });
          }

          if (image.length > PROFILE_IMAGE_MAX) {
            return res.status(400).json({
              success: false,
              message: "Avatar image URL is too long",
            });
          }

          updates.image = image;
        }
      }
    }

    // Professional fields are only editable for doctor accounts.
    if (currentRole === "doctor") {
      const doctorTextFields = [
        ["department", "Department", 80],
        ["specialtyTitle", "Specialty title", 100],
        ["clinic", "Clinic affiliation", 120],
        ["city", "City", 80],
        ["licenseNumber", "License number", 60],
      ];

      for (const [field, label, maxLength] of doctorTextFields) {
        if (!Object.hasOwn(body, field)) continue;

        if (typeof body[field] !== "string") {
          return res.status(400).json({
            success: false,
            message: `${label} must be text`,
          });
        }

        const value = body[field].trim();

        if (value.length > maxLength) {
          return res.status(400).json({
            success: false,
            message: `${label} must be at most ${maxLength} characters`,
          });
        }

        updates[field] = value;
      }

      if (Object.hasOwn(body, "consultationFee")) {
        const feeRaw = body.consultationFee;

        if (feeRaw === null || feeRaw === undefined || feeRaw === "") {
          updates.consultationFee = "";
        } else {
          const fee = Number(feeRaw);

          if (
            typeof feeRaw === "boolean" ||
            !Number.isFinite(fee) ||
            fee < 0 ||
            fee > 1000000
          ) {
            return res.status(400).json({
              success: false,
              message: "Enter a valid consultation fee",
            });
          }

          updates.consultationFee = String(fee);
        }
      }
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({
        success: false,
        message: "No profile changes were provided",
      });
    }

    updates.updatedAt = new Date();

    const updated = await userCollection.findOneAndUpdate(
      { _id: current._id },
      { $set: updates },
      { returnDocument: "after" },
    );

    if (!updated) {
      return res.status(404).json({
        success: false,
        message: "User profile not found",
      });
    }

    res.status(200).json({
      success: true,
      message: "Profile updated successfully",
      data: { profile: serializeProfile(updated) },
    });
  } catch (error) {
    console.error("Update profile error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to update profile",
    });
  }
};

app.get(["/api/profile", "/profile"], verifyAuthenticatedUser, getMyProfile);

app.patch(
  ["/api/profile", "/profile"],
  verifyAuthenticatedUser,
  updateMyProfile,
);

// ======================================
// DOCTOR DASHBOARD OVERVIEW (own data only)
// ======================================
//
// Every figure is derived from the signed-in doctor's own appointments,
// paid transactions and reviews. Other doctors' records are never read.

const DOCTOR_DASHBOARD_UPCOMING_LIMIT = 6;
const DOCTOR_DASHBOARD_REVIEW_LIMIT = 5;
const DASHBOARD_WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** Adds calendar days to a `YYYY-MM-DD` string without timezone drift. */
const addDaysToDateString = (dateString, days) => {
  const [year, month, day] = String(dateString).split("-").map(Number);
  const date = new Date(Date.UTC(year, month - 1, day + days));

  return date.toISOString().slice(0, 10);
};

/** Monday = 0 ... Sunday = 6 for a `YYYY-MM-DD` string. */
const getMondayIndex = (dateString) => {
  const [year, month, day] = String(dateString).split("-").map(Number);
  const weekday = new Date(Date.UTC(year, month - 1, day)).getUTCDay();

  return (weekday + 6) % 7;
};

const getPercentChange = (current, previous) => {
  if (!Number.isFinite(previous) || previous <= 0) return null;

  return Math.round(((current - previous) / previous) * 1000) / 10;
};

const normalizeTransactionStatus = (transaction) =>
  normalizePaymentStatus(
    transaction?.paymentStatus ??
      transaction?.status ??
      transaction?.transactionStatus,
  );

const getTransactionDateValue = (transaction) =>
  toDateOnlyString(
    transaction?.paidAt ??
      transaction?.paymentDate ??
      transaction?.transactionDate ??
      transaction?.createdAt ??
      transaction?.updatedAt,
  );

const getTransactionAmountValue = (transaction, fallback = 0) =>
  toNumber(
    transaction?.amount ?? transaction?.fee ?? transaction?.total ?? fallback,
    fallback,
  );

/**
 * Maps patient ObjectId strings and emails to their current name/image so
 * avatars on the dashboard stay in sync with profile settings.
 */
const buildPatientDirectory = async (patientIds = [], emails = []) => {
  const variants = [
    ...new Map(
      patientIds
        .filter(Boolean)
        .flatMap((id) => objectIdVariants(id))
        .map((variant) => [mapKey(variant), variant]),
    ).values(),
  ];
  const normalizedEmails = [
    ...new Set(emails.map((email) => normalizeEmail(email)).filter(Boolean)),
  ];
  const clauses = [];

  if (variants.length) clauses.push({ _id: { $in: variants } });

  for (const email of normalizedEmails) {
    clauses.push({
      email: { $regex: `^${escapeRegex(email)}$`, $options: "i" },
    });
  }

  const directory = new Map();

  if (!clauses.length) return directory;

  const docs = await userCollection
    .find({ $or: clauses })
    .project({ name: 1, email: 1, image: 1 })
    .toArray();

  for (const doc of docs) {
    const entry = {
      name: doc.name || "",
      email: doc.email || "",
      image: doc.image || null,
    };

    directory.set(mapKey(doc._id), entry);
    if (doc.email) directory.set(mapKey(normalizeEmail(doc.email)), entry);
  }

  return directory;
};

const findPatientEntry = (directory, patientId, patientEmail) => {
  if (patientId) {
    const byId = directory.get(mapKey(patientId));
    if (byId) return byId;
  }

  const email = normalizeEmail(patientEmail);
  return email ? directory.get(mapKey(email)) || null : null;
};

const getDoctorDashboard = async (req, res) => {
  try {
    const doctorId = req.doctor.doctorId;
    const doctorVariants = objectIdVariants(doctorId);
    const now = getDhakaNow();
    const today = now.date;

    const [doctorDoc, appointmentDocs, reviewDocs] = await Promise.all([
      userCollection.findOne({ _id: { $in: doctorVariants } }),
      appointmentsCollection
        .find({ doctorId: { $in: doctorVariants } })
        .sort({ date: 1, startTime: 1 })
        .toArray(),
      reviewsCollection
        .find({ doctorId: { $in: doctorVariants } })
        .sort({ createdAt: -1, date: -1, reviewedAt: -1 })
        .toArray(),
    ]);

    const appointmentIdVariants = [
      ...new Map(
        appointmentDocs
          .flatMap((doc) => objectIdVariants(doc._id))
          .map((variant) => [mapKey(variant), variant]),
      ).values(),
    ];

    const transactionClauses = [{ doctorId: { $in: doctorVariants } }];

    if (appointmentIdVariants.length) {
      transactionClauses.push({
        appointmentId: { $in: appointmentIdVariants },
      });
    }

    const transactionDocs = await transactionsCollection
      .find({ $or: transactionClauses })
      .toArray();

    const patientDirectory = await buildPatientDirectory(
      [
        ...appointmentDocs.map((doc) => doc.patientId),
        ...reviewDocs.map((doc) => doc.patientId),
      ]
        .filter((id) => id !== null && id !== undefined && id !== "")
        .map(String),
      [
        ...appointmentDocs.map((doc) => doc.patientEmail || doc.email),
        ...reviewDocs.map(
          (doc) => doc.patientEmail || doc.reviewerEmail || doc.email,
        ),
      ]
        .filter(Boolean)
        .map(String),
    );

    const paidAppointmentKeys = new Set();
    const refundedAppointmentKeys = new Set();

    for (const transaction of transactionDocs) {
      const key = mapKey(transaction.appointmentId);
      if (!key) continue;

      const status = normalizeTransactionStatus(transaction);

      if (status === "success") paidAppointmentKeys.add(key);
      if (status === "refunded") refundedAppointmentKeys.add(key);
    }

    const serializedAppointments = await enrichAppointments(appointmentDocs);
    const appointments = serializedAppointments.map((appointment, index) => {
      const source = appointmentDocs[index] || {};
      const patient = findPatientEntry(
        patientDirectory,
        appointment.patientId,
        source.patientEmail || source.email,
      );
      const transactionKey = mapKey(appointment.id);
      let paymentStatus = "unpaid";

      if (
        appointment.paymentStatus === "refunded" ||
        refundedAppointmentKeys.has(transactionKey)
      ) {
        paymentStatus = "refunded";
      } else if (
        appointment.paymentStatus === "success" ||
        paidAppointmentKeys.has(transactionKey)
      ) {
        paymentStatus = "paid";
      }

      return {
        id: appointment.id,
        patientId: appointment.patientId,
        patientName: appointment.patientName || patient?.name || "Patient",
        patientEmail:
          source.patientEmail || source.email || patient?.email || "",
        patientImage: source.patientImage || patient?.image || null,
        date: appointment.date,
        startTime: appointment.startTime,
        endTime: appointment.endTime,
        mode: appointment.mode,
        fee: appointment.fee,
        currency: appointment.currency,
        status: appointment.status,
        paymentStatus,
        reason: String(
          source.primarySymptoms ?? source.symptoms ?? source.reason ?? "",
        ).trim(),
        createdAt: appointment.createdAt,
      };
    });

    // ---- Today's appointments & schedule ----
    const todaysActive = appointments
      .filter(
        (appointment) =>
          appointment.date === today && appointment.status !== "cancelled",
      )
      .sort((a, b) => String(a.startTime).localeCompare(String(b.startTime)));
    const completedToday = todaysActive.filter(
      (appointment) => appointment.status === "completed",
    ).length;
    const remainingToday = todaysActive.filter(
      (appointment) =>
        appointment.status === "pending" || appointment.status === "confirmed",
    );
    const nextAppointment =
      remainingToday.find((appointment) => appointment.startTime >= now.time) ||
      remainingToday[0] ||
      null;

    // ---- Unique patients + month-over-month growth ----
    const firstVisitByPatient = new Map();

    for (const appointment of appointments) {
      const key = mapKey(
        appointment.patientId ||
          appointment.patientEmail ||
          appointment.patientName,
      );
      if (!key) continue;

      const date = appointment.date || "";
      const existing = firstVisitByPatient.get(key);

      if (!existing) {
        firstVisitByPatient.set(key, date);
      } else if (date && (!existing || date < existing)) {
        firstVisitByPatient.set(key, date);
      }
    }

    const currentMonth = today.slice(0, 7);
    const lastMonth = addDaysToDateString(`${currentMonth}-01`, -1).slice(0, 7);
    let newPatientsThisMonth = 0;
    let newPatientsLastMonth = 0;

    for (const firstDate of firstVisitByPatient.values()) {
      const month = firstDate ? firstDate.slice(0, 7) : "";

      if (month === currentMonth) newPatientsThisMonth += 1;
      else if (month === lastMonth) newPatientsLastMonth += 1;
    }

    const patientGrowthPercent = getPercentChange(
      newPatientsThisMonth,
      newPatientsLastMonth,
    );

    // ---- Weekly earnings (successfully paid transactions only) ----
    const weekStart = addDaysToDateString(today, -getMondayIndex(today));
    const weekEnd = addDaysToDateString(weekStart, 6);
    const previousWeekStart = addDaysToDateString(weekStart, -7);
    const previousWeekEnd = addDaysToDateString(weekStart, -1);

    const dailyEarnings = new Array(7).fill(0);
    const weeklyCurrencies = new Set();
    let weeklyTotal = 0;
    let previousWeekTotal = 0;

    for (const transaction of transactionDocs) {
      if (normalizeTransactionStatus(transaction) !== "success") continue;

      const date = getTransactionDateValue(transaction);
      if (!date) continue;

      const amount = getTransactionAmountValue(transaction, 0);

      if (date >= weekStart && date <= weekEnd) {
        dailyEarnings[getMondayIndex(date)] += amount;
        weeklyTotal += amount;

        if (transaction.currency) {
          weeklyCurrencies.add(
            String(transaction.currency).trim().toUpperCase(),
          );
        }
      } else if (date >= previousWeekStart && date <= previousWeekEnd) {
        previousWeekTotal += amount;
      }
    }

    const weeklyCurrency =
      weeklyCurrencies.size === 1 ? [...weeklyCurrencies][0] : "BDT";
    const weeklyPercentChange = getPercentChange(
      weeklyTotal,
      previousWeekTotal,
    );
    const weeklyEarnings = {
      weekStart,
      weekEnd,
      previousWeekStart,
      previousWeekEnd,
      currency: weeklyCurrency,
      total: weeklyTotal,
      previousWeekTotal,
      percentChange: weeklyPercentChange,
      days: DASHBOARD_WEEKDAYS.map((day, index) => ({
        date: addDaysToDateString(weekStart, index),
        day,
        earnings: dailyEarnings[index],
      })),
    };

    // ---- Ratings & recent reviews ----
    const reviewSummary = summarizeReviews(reviewDocs);
    const recentReviews = reviewDocs
      .map((doc) => {
        const rating = getReviewRating(doc);
        if (rating === null) return null;

        const patientId =
          doc.patientId !== null && doc.patientId !== undefined
            ? String(doc.patientId)
            : "";
        const patientEmail =
          doc.patientEmail || doc.reviewerEmail || doc.email || "";
        const patient = findPatientEntry(
          patientDirectory,
          patientId,
          patientEmail,
        );
        const patientName =
          String(
            doc.patientName ||
              doc.reviewerName ||
              doc.authorName ||
              doc.userName ||
              doc.name ||
              patient?.name ||
              "Patient",
          ).trim() || "Patient";
        const createdAt = toIsoString(
          doc.createdAt ?? doc.reviewedAt ?? doc.date ?? doc.updatedAt,
        );

        return {
          id: String(doc._id),
          patientName,
          patientImage:
            doc.patientImage ||
            doc.reviewerImage ||
            doc.userImage ||
            patient?.image ||
            null,
          rating,
          comment: getReviewComment(doc),
          createdAt,
        };
      })
      .filter(Boolean)
      .sort((a, b) =>
        String(b.createdAt || "").localeCompare(String(a.createdAt || "")),
      )
      .slice(0, DOCTOR_DASHBOARD_REVIEW_LIMIT);

    // ---- Upcoming appointments (pending + confirmed, today onward) ----
    const upcomingAppointments = appointments
      .filter(
        (appointment) =>
          (appointment.status === "pending" ||
            appointment.status === "confirmed") &&
          appointment.date >= today,
      )
      .sort((a, b) =>
        `${a.date || "9999-99-99"}T${a.startTime || "00:00"}`.localeCompare(
          `${b.date || "9999-99-99"}T${b.startTime || "00:00"}`,
        ),
      );

    const doctor = {
      id: String(req.doctor.doctorId),
      name: doctorDoc?.name || req.doctor.doctorName || "Doctor",
      email: doctorDoc?.email || req.doctor.email || "",
      image: doctorDoc?.image || null,
      department: doctorDoc?.department || "",
      specialtyTitle: doctorDoc?.specialtyTitle || "",
      clinic: doctorDoc?.clinic || req.doctor.clinicId || "",
      city: doctorDoc?.city || "",
    };

    res.status(200).json({
      success: true,
      message: "Doctor dashboard retrieved successfully",
      data: {
        doctor,
        today,
        nowTime: now.time,
        stats: {
          todayAppointments: {
            total: todaysActive.length,
            completed: completedToday,
            remaining: remainingToday.length,
            nextTime: nextAppointment?.startTime || null,
          },
          totalPatients: {
            total: firstVisitByPatient.size,
            newThisMonth: newPatientsThisMonth,
            newLastMonth: newPatientsLastMonth,
            growthPercent: patientGrowthPercent,
          },
          weeklyEarnings: {
            total: weeklyTotal,
            previousWeekTotal,
            percentChange: weeklyPercentChange,
            currency: weeklyCurrency,
            weekStart,
            weekEnd,
          },
          averageRating: {
            rating: reviewSummary.rating,
            reviewCount: reviewSummary.reviewCount,
          },
        },
        todaySchedule: todaysActive.map((appointment) => ({
          id: appointment.id,
          time: appointment.startTime,
          startTime: appointment.startTime,
          endTime: appointment.endTime,
          patientName: appointment.patientName,
          patientImage: appointment.patientImage,
          reason: appointment.reason || "Consultation",
          mode: appointment.mode,
          status: appointment.status,
          paymentStatus: appointment.paymentStatus,
        })),
        weeklyEarnings,
        upcomingAppointments: upcomingAppointments.slice(
          0,
          DOCTOR_DASHBOARD_UPCOMING_LIMIT,
        ),
        upcomingTotal: upcomingAppointments.length,
        recentReviews,
      },
    });
  } catch (error) {
    console.error("Get doctor dashboard error:", error);

    res.status(500).json({
      success: false,
      message: "Failed to retrieve doctor dashboard",
    });
  }
};

app.get(
  ["/api/doctor/dashboard", "/doctor/dashboard"],
  verifyDoctor,
  getDoctorDashboard,
);

// ======================================
// AI HEALTH ASSISTANT (Gemini chat)
// POST /api/chat
// ======================================
//
// Authenticated for every CareSync role. Gemini is called only on the server
// (chat/gemini.service.js reads GEMINI_API_KEY / GEMINI_MODEL from .env) and
// recommended doctors are read from the same approved `user` records the
// public directory uses.

app.use(
  "/api/chat",
  createChatRouter({
    userCollection,
    reviewsCollection,
    verifyAuthenticatedUser,
  }),
);

// ======================================
// HOME ROUTE
// ======================================

app.get("/", (req, res) => {
  res.send("CareSync Server is Running!");
});

// ======================================
// Fallbacks (always JSON so the frontend can show the message)
// ======================================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Route not found: ${req.method} ${req.originalUrl}`,
  });
});

// Centralized error handler: Express 5 forwards rejected async handlers here,
// so a failure never escapes as an HTML error page.
app.use((err, req, res, _next) => {
  console.error(`[${req.method} ${req.originalUrl}]`, err);

  const status = err?.status || err?.statusCode || 500;

  res.status(status).json({
    success: false,
    message: err?.message || "Internal server error",
  });
});

// ======================================
// START SERVER
// ======================================

app.listen(PORT, () => {
  console.log(`CareSync server listening on port ${PORT}`);
});

export default app;
