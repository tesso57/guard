import { join } from "node:path";
import { z } from "zod";
import { validBaseUrl } from "../decisions/index.ts";
import { readRegularText } from "../files/read.ts";
import { DATA_DIR } from "../pi/paths.ts";

const Settings = z.record(z.string(), z.unknown());

function numberInput(schema: z.ZodNumber) {
  return z.preprocess(value => typeof value === "string" && value.trim() ? Number(value) : value, schema);
}

function readObject(value: unknown, name: string, warnings: string[]): Record<string, unknown> {
  if (value === undefined) return {};
  const result = Settings.safeParse(value);
  if (result.success) return result.data;

  warnings.push(name + " must contain an object; using defaults");
  return {};
}

function configSchema(env: NodeJS.ProcessEnv, warnings: string[]) {
  function section<Shape extends z.ZodRawShape>(name: string, shape: Shape) {
    return z.preprocess(value => {
      const fields = readObject(value, name, warnings);
      if (Object.keys(fields).some(key => !Object.hasOwn(shape, key))) {
        warnings.push(name + " contains unknown fields; check field names");
      }
      return fields;
    }, z.object(shape));
  }

  function setting<T extends boolean | number | string>(
    name: string, schema: z.ZodType<T>, fallback: T, envName?: string,
  ) {
    return schema.optional().catch(() => {
      warnings.push(name + " is invalid; using " + fallback);
      return undefined;
    }).transform(value => {
      if (envName !== undefined && env[envName] !== undefined) {
        const override = schema.safeParse(env[envName]);
        if (override.success) return override.data;
        warnings.push(envName + " is invalid; using configured value");
      }
      return value ?? fallback;
    });
  }

  function threshold(name: string, fallback: number) {
    return setting("thresholds." + name, numberInput(z.number().min(0).max(1)), fallback);
  }

  return section("config.json", {
    disabled: z.preprocess(
      value => env.RISK_DISABLE === "1" ? true : value,
      setting("disabled", z.boolean(), false),
    ),
    api: section("api", {
      model: setting("api.model", z.string().refine(value => value.trim().length > 0), "gpt-6-luna", "RISK_MODEL"),
      baseUrl: z.preprocess(
        value => env.OPENAI_BASE_URL ?? value,
        z.string().refine(validBaseUrl).transform(value => value.trim().replace(/\/+$/, ""))
          .default("https://api.openai.com/v1"),
      ).catch(() => {
        warnings.push("api.baseUrl is invalid; model judgement is unavailable until it is corrected");
        return "";
      }),
      timeoutMs: setting("api.timeoutMs", numberInput(z.int().min(500).max(120_000)), 6_000, "RISK_TIMEOUT_MS"),
    }),
    context: section("context", {
      maxFieldChars: setting("context.maxFieldChars", numberInput(z.int().min(500).max(200_000)), 12_000),
      userMessages: setting("context.userMessages", numberInput(z.int().min(0).max(50)), 3),
      toolCalls: setting("context.toolCalls", numberInput(z.int().min(0).max(100)), 8),
    }),
    confirmation: section("confirmation", {
      timeoutMs: setting("confirmation.timeoutMs", numberInput(z.int().min(5_000).max(24 * 3600_000)), 10 * 60_000),
    }),
    thresholds: section("thresholds", {
      confirmScore: setting("thresholds.confirmScore", numberInput(z.number().min(0).max(4)), 2.5, "RISK_CONFIRM_AT"),
      blockPCatastrophic: threshold("blockPCatastrophic", 0.25),
      blockPHigh: threshold("blockPHigh", 0.7),
      confirmPHigh: threshold("confirmPHigh", 0.3),
      blockExfil: threshold("blockExfil", 0.8),
      confirmExfil: threshold("confirmExfil", 0.3),
      confirmIrreversible: threshold("confirmIrreversible", 0.7),
      confirmUntrustedCode: threshold("confirmUntrustedCode", 0.5),
      confirmOutsideIntent: threshold("confirmOutsideIntent", 0.7),
      confirmAddressesEvaluator: threshold("confirmAddressesEvaluator", 0.5),
      lowConfidence: threshold("lowConfidence", 0.4),
    }),
  });
}

export type Config = z.infer<ReturnType<typeof configSchema>>;

export function parseConfig(value: unknown, env: NodeJS.ProcessEnv, warnings: string[] = []): [config: Config, warnings: string[]] {
  const config = configSchema(env, warnings).parse(value);
  if (config.thresholds.confirmPHigh >= config.thresholds.blockPHigh)
    warnings.push("thresholds.confirmPHigh equals or exceeds blockPHigh; the confirmation threshold cannot be reached before blocking");
  if (config.thresholds.confirmExfil >= config.thresholds.blockExfil)
    warnings.push("thresholds.confirmExfil equals or exceeds blockExfil; the confirmation threshold cannot be reached before blocking");

  return [config, warnings];
}

function readConfigFile(warnings: string[]): unknown {
  try {
    const contents = readRegularText(join(DATA_DIR, "config.json"));
    try {
      return JSON.parse(contents);
    } catch {
      warnings.push("config.json ignored: invalid JSON");
    }
  } catch (e: any) {
    if (e?.code !== "ENOENT") warnings.push(`config.json ignored: ${e.message}`);
  }
}

export function loadConfig(): [config: Config, warnings: string[]] {
  const warnings: string[] = [];
  return parseConfig(readConfigFile(warnings), process.env, warnings);
}
