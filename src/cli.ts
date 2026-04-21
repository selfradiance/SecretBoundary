#!/usr/bin/env node

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { ZodError } from "zod";

import { evaluateRequestAgainstPolicy } from "./evaluator.js";
import { PolicySchema, RequestSchema } from "./schemas.js";

interface CliArgs {
  artifactPath: string;
  policyPath: string;
  requestPath: string;
}

function printUsage(): void {
  console.log(`Usage:
  secret-boundary --request <path> --policy <path> [--artifact <path>]

Options:
  -r, --request   Path to a request JSON file
  -p, --policy    Path to a policy JSON file
  -a, --artifact  Output path for the machine-readable decision artifact
  -h, --help      Show this message

Exit codes:
  0 allow
  1 deny
  2 usage, validation, or runtime error`);
}

function parseArgs(argv: string[]): CliArgs | null {
  let requestPath: string | undefined;
  let policyPath: string | undefined;
  let artifactPath: string | undefined;

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];

    if (argument === "-h" || argument === "--help") {
      return null;
    }

    const nextValue = argv[index + 1];

    if (argument === "-r" || argument === "--request") {
      if (nextValue === undefined) {
        throw new Error(`Missing value for ${argument}`);
      }

      requestPath = nextValue;
      index += 1;
      continue;
    }

    if (argument === "-p" || argument === "--policy") {
      if (nextValue === undefined) {
        throw new Error(`Missing value for ${argument}`);
      }

      policyPath = nextValue;
      index += 1;
      continue;
    }

    if (argument === "-a" || argument === "--artifact") {
      if (nextValue === undefined) {
        throw new Error(`Missing value for ${argument}`);
      }

      artifactPath = nextValue;
      index += 1;
      continue;
    }

    throw new Error(`Unknown argument: ${argument}`);
  }

  if (requestPath === undefined || policyPath === undefined) {
    throw new Error("Both --request and --policy are required.");
  }

  return {
    artifactPath: artifactPath ?? "secret-boundary-decision.json",
    policyPath,
    requestPath,
  };
}

async function readJsonFile(filePath: string): Promise<unknown> {
  const raw = await readFile(resolve(filePath), "utf8");
  return JSON.parse(raw) as unknown;
}

function formatValidationError(error: ZodError): string {
  return error.issues
    .map((issue) => {
      const location = issue.path.length > 0 ? issue.path.join(".") : "(root)";
      return `${location}: ${issue.message}`;
    })
    .join("\n");
}

function formatDecisionOutput(decisionArtifactPath: string, decision: ReturnType<typeof evaluateRequestAgainstPolicy>): string {
  const lines = [
    `Decision: ${decision.decision.toUpperCase()}`,
    `Reason: ${decision.reason}`,
    `Matched rule: ${decision.matchedRule.field} = ${decision.matchedRule.value}`,
  ];

  if (decision.matchedRule.path !== undefined) {
    lines.push(`Matched path: ${decision.matchedRule.path}`);
  }

  if (decision.matchedRule.detail !== undefined) {
    lines.push(`Rule detail: ${decision.matchedRule.detail}`);
  }

  lines.push(`Actor: ${decision.requestSummary.actor}`);
  lines.push(`Tool: ${decision.requestSummary.tool}`);
  lines.push(`Method: ${decision.requestSummary.method}`);
  lines.push(`Hostname: ${decision.requestSummary.hostname}`);
  lines.push(`Purpose: ${decision.requestSummary.purpose}`);
  lines.push(`Artifact: ${decisionArtifactPath}`);

  return lines.join("\n");
}

async function main(): Promise<number> {
  try {
    const parsedArgs = parseArgs(process.argv.slice(2));

    if (parsedArgs === null) {
      printUsage();
      return 0;
    }

    const requestJson = await readJsonFile(parsedArgs.requestPath);
    const policyJson = await readJsonFile(parsedArgs.policyPath);
    const request = RequestSchema.parse(requestJson);
    const policy = PolicySchema.parse(policyJson);
    const decision = evaluateRequestAgainstPolicy(request, policy);
    const artifactPath = resolve(parsedArgs.artifactPath);
    const artifact = {
      decision: decision.decision,
      matchedRule: decision.matchedRule,
      policyFile: resolve(parsedArgs.policyPath),
      reason: decision.reason,
      requestFile: resolve(parsedArgs.requestPath),
      requestSummary: decision.requestSummary,
    };

    await mkdir(dirname(artifactPath), { recursive: true });
    await writeFile(`${artifactPath}`, `${JSON.stringify(artifact, null, 2)}\n`, "utf8");

    console.log(formatDecisionOutput(artifactPath, decision));
    return decision.decision === "allow" ? 0 : 1;
  } catch (error) {
    if (error instanceof ZodError) {
      console.error(`Input validation failed:\n${formatValidationError(error)}`);
      return 2;
    }

    if (error instanceof Error) {
      console.error(error.message);
      return 2;
    }

    console.error("Unknown CLI failure");
    return 2;
  }
}

const exitCode = await main();
process.exit(exitCode);
