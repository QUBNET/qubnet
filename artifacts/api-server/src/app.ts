import express, { type Express } from "express";
import compression from "compression";
import pinoHttp from "pino-http";
import router from "./routes";
import { logger } from "./lib/logger";

const app: Express = express();

app.use(
  pinoHttp({
    logger,
    serializers: {
      req(req) {
        return {
          id: req.id,
          method: req.method,
          url: req.url?.split("?")[0],
        };
      },
      res(res) {
        return {
          statusCode: res.statusCode,
        };
      },
    },
  }),
);
// The web app calls the API from the same origin, so no CORS headers are sent.
app.disable("x-powered-by");
app.use((_req, res, next) => {
  res.set({
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
  });
  next();
});
// Large wallet reports are repetitive JSON and shrink well.
app.use(compression());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use("/api", router);

// Express would print a bad request body's parse error, which can quote the
// body. Answer body errors here so scanned addresses and RPC URLs are not logged.
app.use((err: { type?: string; status?: number }, _req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (!err.type) {
    next(err);
    return;
  }
  res.status(err.status ?? 400).json({ error: "Invalid request body." });
});

export default app;
