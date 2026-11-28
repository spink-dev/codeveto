import { spawn, execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import jwt from "jsonwebtoken";
import type { Request, Response } from "express";

const verifyOptions = { algorithms: ["RS256"] as jwt.Algorithm[] };

export function register(app: any, repo: any, publicKey: string) {
  app.get("/search", (req: Request, res: Response) => {
    res.render("results", { q: req.query.q });
  });

  app.get("/files/:name", async (req: Request, res: Response) => {
    const { name } = req.params;
    const safe = path.basename(String(name));
    res.send(await readFile(path.join("uploads", safe)));
  });

  app.get("/users/:id", async (req: Request, res: Response) => {
    const alias = "u";
    const user = await repo
      .createQueryBuilder(alias)
      .where(`${alias}.id = :id`, { id: req.params.id })
      .getOne();
    res.json(user);
  });

  app.post("/build", (req: Request, res: Response) => {
    const child = spawn("npm", ["run", "build"], {
      shell: process.platform === "win32",
      stdio: "inherit",
    });
    child.on("close", (code: number) => res.json({ code }));
  });

  app.post("/convert", (req: Request, res: Response) => {
    execFile("convert", [String(req.body.file), "out.png"], (err) => {
      res.json({ ok: !err });
    });
  });

  app.get("/me", (req: Request, res: Response) => {
    const claims = jwt.verify(String(req.headers.authorization), publicKey, verifyOptions);
    setTimeout(() => res.json(claims), 0);
  });
}
