import mainnet from "./mainnet";
import { Router, type IRouter } from "express";
import healthRouter from "./health";
import scanRouter from "./scan";

const router: IRouter = Router();

router.use(healthRouter);
router.use(scanRouter);
router.use(mainnet);

export default router;
