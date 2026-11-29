import express from "express";
import { exec } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

import { validate } from "./compiler/LuauCompiler.js";
import { lex } from "./lexer/Lexer.js";
import { parse } from "./parser/Parser.js";
import { obfuscate } from "./obfuscator/Obfuscator.js";
import { printChunk, printChunkOneLine } from "./obfuscator/Printer.js";
import { protect } from "./core/protect.js";
import type { ProtectionTier } from "./core/ProtectionProfile.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const app = express();
const PORT = 3000;

app.use(express.json());

app.use(express.static(join(__dirname, "..", "public")));

app.post("/api/validate", (req: express.Request, res: express.Response) => {
  try {
    const { code } = req.body;
    if (typeof code !== "string") {
      return res.status(400).json({ error: "Invalid 'code' parameter" }) as any;
    }
    console.log(`[API] /api/validate - Code length: ${code.length} characters`);
    const result = validate(code);
    res.json(result);
  } catch (err: any) {
    console.error("[API-ERROR] /api/validate failed:", err);
    res.status(500).json({ error: `Server error: ${err.message}` });
  }
});

app.post("/api/obfuscate", (req: express.Request, res: express.Response) => {
  try {
    const { code, options } = req.body;
    if (typeof code !== "string") {
      return res.status(400).json({ error: "Invalid 'code' parameter" }) as any;
    }

    const opts = options || {};
    const vmType = opts.vmType as string | undefined;
    const tierOpt = opts.tier as string | undefined;
    const oneLineOpt = opts.oneLine === true;
    const noRename = opts.noRename === true;
    const noPreserve = opts.noPreserve === true;

    if (vmType === "stack") {
      return res.status(400).json({
        error:
          'vmType "stack" removed from product; use options.tier lite|standard|hostile',
      }) as any;
    }

    // Product default: protect tiers (register spine). Explicit tier or omit → protect.
    const tier: ProtectionTier =
      tierOpt === "lite" || tierOpt === "standard" || tierOpt === "hostile"
        ? tierOpt
        : "standard";

    console.log(
      `[API] /api/obfuscate - tier=${tier} vmType=${vmType ?? "(default)"} length=${code.length}`
    );

    let output: string;

    if (vmType === "none") {
      const { tokens, errors: lexErrors } = lex(code);
      if (lexErrors.length > 0) {
        return res.status(400).json({ error: "Lexer error", details: lexErrors });
      }
      const ast = parse(tokens);
      const obfuscated = obfuscate(ast, {
        renameLocals: !noRename,
        preserveGlobals: !noPreserve,
      });
      output = oneLineOpt ? printChunkOneLine(obfuscated) : printChunk(obfuscated);
    } else {
      output = protect(code, {
        tier,
        seed: typeof opts.seed === "number" ? opts.seed : undefined,
        outerBlob: opts.outerBlob === true ? true : undefined,
        cff: opts.cff === true ? true : undefined,
      });
    }

    res.json({ output });
  } catch (err: any) {
    console.error("Obfuscation error:", err);
    res.status(500).json({ error: `Server error: ${err.message}` });
  }
});

app.listen(PORT, () => {
  const url = `http://localhost:${PORT}`;
  console.log(`\nEternal Protection Server running at: ${url}`);
  console.log("Press CTRL+C to terminate.\n");

  exec(`start ${url}`, (err) => {
    if (err) {
      console.log(
        `Note: Failed to open browser automatically. Please navigate manually to ${url}`
      );
    } else {
      console.log(`Browser automatically opened at ${url}`);
    }
  });
});
