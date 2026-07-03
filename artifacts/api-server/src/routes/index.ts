import { Router, type IRouter } from "express";
import healthRouter from "./health";
import protectRouter from "./protect";
import crashRouter from "./crash";

const router: IRouter = Router();

router.use(healthRouter);
router.use(protectRouter);
router.use(crashRouter);

export default router;
