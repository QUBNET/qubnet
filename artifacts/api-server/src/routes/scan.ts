import { Router, type IRouter } from "express";
import {
  ClassifyAddressBody,
  ScanWalletBody,
} from "@workspace/api-zod";
import { buildPqcAssessment } from "../lib/pqc";
import {
  buildSampleScan,
  classifyAddressWithOptionalLive,
  scanWalletLive,
} from "../lib/solana-scanner";

const router: IRouter = Router();

router.post("/scan/wallet", async (req, res) => {
  const parsed = ScanWalletBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Invalid scan request parameters",
      details: parsed.error.issues.map((i) => i.message).join("; "),
    });
    return;
  }

  try {
    const report = await scanWalletLive(parsed.data);
    res.json(report);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Failed to scan Solana wallet";
    const status =
      message.includes("Invalid") ||
      message.includes("required") ||
      message.includes("Unsupported") ||
      message.includes("not permitted")
        ? 400
        : 502;
    res.status(status).json({ error: message });
  }
});

router.get("/scan/sample", (_req, res) => {
  res.json(buildSampleScan());
});

router.post("/scan/address", async (req, res) => {
  const parsed = ClassifyAddressBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Invalid address classification request",
      details: parsed.error.issues.map((i) => i.message).join("; "),
    });
    return;
  }

  try {
    const profile = await classifyAddressWithOptionalLive(parsed.data);
    res.json(profile);
  } catch (err) {
    res.status(400).json({
      error:
        err instanceof Error ? err.message : "Failed to classify Solana address",
    });
  }
});

router.get("/pqc/standards", (_req, res) => {
  res.json(buildPqcAssessment());
});

export default router;
