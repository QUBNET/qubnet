import { Router, type IRouter } from "express";
import {
  AnalyzeTransactionBody,
  ClassifyAddressBody,
  InspectProgramsBody,
  ScanWalletBody, ReadSquadsBody, ReadSquadsResponse,
  ReadAuthoritiesBody, ReadAuthoritiesResponse,
  CheckBn254Body, CheckBn254Response,
  MapProgramBody, MapProgramResponse,
} from "@workspace/api-zod";
import { buildPqcAssessment } from "../lib/pqc";
import {
  analyzeTransactionLive,
  classifyAddressWithOptionalLive,
  inspectProgramsLive,
  scanWalletLive, linkedPolicy,
} from "../lib/solana-scanner";
import { readAuthorities } from "../lib/authorities";
import { checkBn254 } from "../lib/bn254";
import { mapProgram } from "../lib/program-map";

const router: IRouter = Router();

router.post('/scan/authorities', async (req,res)=>{
  const parsed=ReadAuthoritiesBody.safeParse(req.body);
  if(!parsed.success){res.status(400).json({error:'Provide 1 to 20 Solana addresses and a network.'});return;}
  try {res.json(ReadAuthoritiesResponse.parse(await readAuthorities(parsed.data)));}
  catch(err){
    const message=err instanceof Error ? err.message : '';
    if(/Invalid|required|not permitted|must use/.test(message)) res.status(400).json({error:message});
    else res.status(502).json({error:'Unable to read authorities from RPC.'});
  }
});

router.post('/scan/bn254', async (req,res)=>{
  const parsed=CheckBn254Body.safeParse(req.body);
  if(!parsed.success){res.status(400).json({error:'Provide 1 to 25 program IDs and a network.'});return;}
  try {res.json(CheckBn254Response.parse(await checkBn254(parsed.data)));}
  catch(err){
    const message=err instanceof Error ? err.message : '';
    if(/Invalid|required|not permitted|must use/.test(message)) res.status(400).json({error:message});
    else res.status(502).json({error:'Unable to read programs from RPC.'});
  }
});

router.post('/scan/program-map', async (req,res)=>{
  const parsed=MapProgramBody.safeParse(req.body);
  if(!parsed.success){res.status(400).json({error:'Provide a program ID and a network.'});return;}
  try {res.json(MapProgramResponse.parse(await mapProgram(parsed.data)));}
  catch(err){
    const message=err instanceof Error ? err.message : '';
    if(/Invalid|required|not permitted|must use/.test(message)) res.status(400).json({error:message});
    else res.status(502).json({error:'Unable to map this program from RPC.'});
  }
});

router.post('/scan/squads', async (req,res)=>{
  const parsed=ReadSquadsBody.safeParse(req.body);
  if(!parsed.success){res.status(400).json({error:'Invalid multisig address, network or vault index.'});return;}
  try {res.json(ReadSquadsResponse.parse(await linkedPolicy(parsed.data)));}
  catch(err){
    const message=err instanceof Error ? err.message : '';
    if(message.startsWith('Invalid')) res.status(400).json({error:message});
    else res.status(502).json({error:'Unable to read Squads policy from RPC.'});
  }
});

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

router.post("/scan/programs", async (req, res) => {
  const parsed = InspectProgramsBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Invalid program inspection request",
      details: parsed.error.issues.map((i) => i.message).join("; "),
    });
    return;
  }

  try {
    const result = await inspectProgramsLive(parsed.data);
    res.json(result);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Failed to inspect Solana programs";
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

router.post("/scan/transaction", async (req, res) => {
  const parsed = AnalyzeTransactionBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Invalid transaction analysis request",
      details: parsed.error.issues.map((i) => i.message).join("; "),
    });
    return;
  }

  try {
    const result = await analyzeTransactionLive(parsed.data);
    res.json(result);
  } catch (err) {
    const statusCode = (err as Error & { statusCode?: number }).statusCode;
    const message =
      err instanceof Error
        ? err.message
        : "Failed to analyze Solana transaction";
    const status =
      statusCode ??
      (message.includes("Invalid") ||
      message.includes("required") ||
      message.includes("Unsupported") ||
      message.includes("not permitted")
        ? 400
        : 502);
    res.status(status).json({ error: message });
  }
});

router.get("/pqc/standards", (_req, res) => {
  res.json(buildPqcAssessment());
});

export default router;
