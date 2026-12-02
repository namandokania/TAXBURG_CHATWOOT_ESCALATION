import express from "express";

const app = express();

app.use(express.json());

app.get("/", (req, res) => {
  res.json({
    status: "ok",
    service: "Chatwoot AI Escalation",
    time: new Date().toISOString()
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "healthy"
  });
});

app.post("/webhooks/chatwoot", (req, res) => {
  console.log("========== CHATWOOT WEBHOOK ==========");
  console.log(JSON.stringify(req.body, null, 2));
  console.log("=======================================");

  res.status(200).json({
    received: true
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Chatwoot escalation service running on port ${PORT}`);
});
