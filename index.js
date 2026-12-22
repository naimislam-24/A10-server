import crypto from "node:crypto";
import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import PDFDocument from "pdfkit";
import "dotenv/config";

const PORT = process.env.PORT || 5000;

const app = express();

// ======================================
// Middleware
// ======================================

app.use(
  cors({
    origin: process.env.CLIENT_URL || "http://localhost:3000",
    credentials: true,
  }),
);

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

await ensurePatientDashboardIndexes();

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
  value === null || value === undefined ? "" : String(value).trim().toLowerCase();

const toNumber = (value, fallback = 0) => {
  const number = Number(value);

  return Number.isFinite(number) ? number : fallback;
};

const toDateOnlyString = (value) => {
  if (!value) return "";

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? "" : value.toISOString().slice(0, 10);
  }

  const raw = String(value).trim();
  const datePrefix = raw.match(/^(\d{4}-\d{2}-\d{2})/);

  if (datePrefix) return datePrefix[1];

  const parsed = new Date(raw);

  return Number.isNaN(parsed.getTime()) ? raw : parsed.toISOString().slice(0, 10);
};

const toIsoString = (value) => {
  if (!value) return null;

  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }

  const parsed = new Date(value);

  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toISOString();
};

const APPOINTMENT_STATUS_VALUES = ["pending", "confirmed", "completed", "cancelled"];

const normalizeAppointmentStatus = (value) => {
  const status = String(value ?? "").trim().toLowerCase();

  if (status === "canceled") return "cancelled";
  if (status === "complete") return "completed";
  if (status === "confirm") return "confirmed";

  return APPOINTMENT_STATUS_VALUES.includes(status) ? status : "pending";
};

const isPendingAppointmentStatus = (value) =>
  String(value ?? "").trim().toLowerCase() === "pending";

const normalizeConsultationMode = (value) => {
  const mode = String(value ?? "").trim().toLowerCase();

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
  const status = String(value ?? "").trim().toLowerCase();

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

    if (String(patient.role || "").trim().toLowerCase() !== "patient") {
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

  return objectIdVariants(patientId).some((variant) => mapKey(variant) === ownerKey);
};

// ======================================
// Patient Data Serializers
// ======================================

const buildDoctorMap = async (doctorIds) => {
  const uniqueIds = [
    ...new Set(doctorIds.filter(isObjectIdString).map((id) => id.toLowerCase())),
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

const serializeAppointment = (doc, doctorMap, slotMap) => {
  const slotIdValue = getAppointmentSlotId(doc);
  const slot = slotMap.get(mapKey(slotIdValue));
  const doctorIdValue = doc.doctorId ?? slot?.doctorId ?? "";
  const doctorId = doctorIdValue ? String(doctorIdValue) : "";
  const doctor = doctorMap.get(mapKey(doctorId));
  const status = normalizeAppointmentStatus(doc.status);

  return {
    id: String(doc._id),
    patientId: doc.patientId !== null && doc.patientId !== undefined ? String(doc.patientId) : "",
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
      doc.clinicName ||
      doc.clinic ||
      slot?.clinicId ||
      doctor?.clinic ||
      "",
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
    createdAt: toIsoString(doc.createdAt),
    updatedAt: toIsoString(doc.updatedAt),
    cancelledAt: toIsoString(doc.cancelledAt),
  };
};

const enrichAppointments = async (docs) => {
  if (!docs.length) return [];

  const slotIds = docs
    .map((doc) => getAppointmentSlotId(doc))
    .filter((slotId) => slotId !== null && slotId !== undefined && slotId !== "")
    .map(String);

  const slotMap = await buildSlotMap(slotIds);
  const doctorIds = new Set();

  for (const doc of docs) {
    if (doc.doctorId) doctorIds.add(String(doc.doctorId));

    const slot = slotMap.get(mapKey(getAppointmentSlotId(doc)));

    if (slot?.doctorId) doctorIds.add(String(slot.doctorId));
  }

  const doctorMap = await buildDoctorMap([...doctorIds]);

  return docs.map((doc) => serializeAppointment(doc, doctorMap, slotMap));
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
    doctorName: doc.doctorName || doctor?.name || appointment?.doctorName || "Doctor",
    patientName: doc.patientName || context.patientName || "",
    amount: toNumber(doc.amount ?? doc.fee ?? doc.total ?? appointment?.fee, 0),
    currency: String(doc.currency || "BDT").toUpperCase(),
    paymentMethod:
      doc.paymentMethod || doc.method || doc.gateway || doc.provider || "Not specified",
    paymentStatus,
    paymentDate: toIsoString(paymentDate),
    createdAt: toIsoString(doc.createdAt),
    canDownloadReceipt: paymentStatus === "success",
  };
};

const enrichTransactions = async (docs, patientName) => {
  if (!docs.length) return [];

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
    appointmentDocs.map((appointment) => [mapKey(appointment._id), appointment]),
  );

  const doctorIds = new Set();

  for (const doc of docs) {
    if (doc.doctorId) doctorIds.add(String(doc.doctorId));

    const appointment = appointmentMap.get(mapKey(doc.appointmentId));

    if (appointment?.doctorId) doctorIds.add(String(appointment.doctorId));
  }

  const doctorMap = await buildDoctorMap([...doctorIds]);
  const context = { appointmentMap, doctorMap, patientName };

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

    if (String(slot.status || "").trim().toLowerCase() !== "booked") {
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

    const result = await slotsCollection.updateOne(
      {
        _id: { $in: slotVariants },
        status: { $regex: /^\s*booked\s*$/i },
      },
      { $set: { status: "Available", updatedAt: new Date() } },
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
  [
    "/api/appointments/patient/:patientId",
    "/appointments/patient/:patientId",
  ],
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
    .text(formatReceiptAmount(transaction.amount, transaction.currency), margin + 18, y + 30, {
      width: contentWidth - 36,
      align: "right",
    });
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

    if (!serializedTransaction || serializedTransaction.paymentStatus !== "success") {
      return res.status(400).json({
        success: false,
        message: "Receipts are only available for successful payments",
      });
    }

    const safeTransactionId = String(serializedTransaction.transactionId).replace(
      /[^a-zA-Z0-9_-]/g,
      "_",
    );
    const filename = `CareSync-Receipt-${safeTransactionId}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${filename}"`,
    );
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
