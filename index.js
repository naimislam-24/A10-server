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
// Doctor Verification (No JWT)
// ======================================

const verifyDoctor = async (req, res, next) => {
  // try {
  console.log(req.query);
  const email = req.body.email || req.query.email;

  console.log(email);

  if (!email) {
    return res.status(400).json({
      success: false,
      message: "Doctor email is required",
    });
  }

  const doctor = await userCollection.findOne({
    email: email,
    role: "doctor",
  });

  console.log(doctor);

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

  console.log(doctor);

  req.doctor = {
    doctorId: doctor._id,
    doctorName: doctor.name,
    clinicId: doctor.clinic,
    email: doctor.email,
  };

  next();
  // } catch (error) {
  //   console.error("Doctor verification error:", error);

  //   res.status(500).json({
  //     success: false,
  //     message: "Doctor verification failed",
  //   });
  // }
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
// START SERVER
// ======================================

app.listen(PORT, () => {
  console.log(`CareSync server listening on port ${PORT}`);
});
