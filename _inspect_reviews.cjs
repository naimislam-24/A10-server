const fs = require("node:fs");
const { MongoClient } = require("mongodb");
const env = fs.readFileSync(".env", "utf8");
const uri = env.match(/MONGODB_URI=(.*)/)[1].trim().replace(/^"|"$/g, "");
(async () => {
  const c = new MongoClient(uri);
  await c.connect();
  const docs = await c.db("caresync").collection("reviews").find({}).toArray();
  console.log("reviews:", docs.length);
  console.log(docs.map((d) => `${d.doctorName}:${d.rating}:${d.appointmentId}`).join("\n"));
  await c.close();
})();
