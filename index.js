// import express from "express";
// import { MongoClient } from "mongodb";
// import cors from "cors";
// const PORT = 5000;
// import "dotenv/config";

// const app = express();
// // app.use(cors());
// app.use(express.json());

// const client = new MongoClient(process.env.MONGODB_URI);
// export async function connectToMongoDB() {
//   try {
//     await client.connect();
//     console.log("You successfully connected to MongoDB!");
//     return client;
//   } catch (err) {
//     console.dir(err);
//   }
// }
// const connectedClient = await connectToMongoDB();
// const db = connectedClient.db("caresync");
// const usersvendorcollection = db.collection("usersvendor");

// // http://localhost:5000
// app.get("/", (req, res) => {
//   res.send("Hello World!");
// });

// app.listen(PORT, () => {
//   console.log(`Example app listening on port ${PORT}`);
// });

import crypto from "node:crypto";
import express from "express";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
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
    // Verify it when present so a caller can only act as the signed-in doctor.
    const authorization = req.headers.authorization || "";
    let tokenPayload = null;
    const bearerMatch = authorization.match(/^Bearer\s+(.+)$/i);

    if (bearerMatch) {
      tokenPayload = await verifyAuthToken(bearerMatch[1].trim());

      if (!tokenPayload) {
        return res.status(401).json({
          success: false,
          message: "Your session has expired. Please sign in again.",
        });
      }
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

const validateSlot = (data) => {
  const { date, startTime, endTime, fee, mode } = data;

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

    console.log(req.doctor);

    const { doctorId, doctorName, clinicId } = req.doctor;

    const overlapping = await checkSlotOverlap(
      doctorId,
      date,
      startTime,
      endTime,
    );
    console.log(overlapping);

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

    const result = await slotsCollection.findOneAndDelete({
      _id: new ObjectId(id),
      doctorId: req.doctor.doctorId,
      status: "Available",
    });

    if (!result) {
      return res.status(404).json({
        success: false,
        message: "Slot not found or already booked",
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
