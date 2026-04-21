import { collectJsonStringLeaves, stableStringify } from "./json.js";
import type {
  BoundaryPolicy,
  BoundaryRequest,
  SecretDetectorName,
} from "./schemas.js";

export type RuleField =
  | "allowedHostnames"
  | "allowedPurposes"
  | "allowedTools"
  | "blockedBodyPatterns"
  | "blockedExactValues"
  | "blockedHeaderNames"
  | "blockedHostnames"
  | "defaultDecision"
  | "secretDetectors";

export interface MatchedRule {
  kind: "allow" | "default_deny" | "deny";
  field: RuleField;
  value: string;
  path?: string;
  detail?: string;
}

export interface RequestSummary {
  actor: string;
  hostname: string;
  method: BoundaryRequest["method"];
  purpose: string;
  tool: BoundaryRequest["tool"];
  url: string;
}

export interface BoundaryDecision {
  decision: "allow" | "deny";
  matchedRule: MatchedRule;
  reason: string;
  requestSummary: RequestSummary;
}

interface StringSource {
  path: string;
  value: string;
}

const SECRET_DETECTORS: Record<
  SecretDetectorName,
  { description: string; pattern: RegExp }
> = {
  aws_access_key_id: {
    description: "AWS access key ID",
    pattern: /\bAKIA[0-9A-Z]{16}\b/u,
  },
  github_pat: {
    description: "GitHub personal access token",
    pattern: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b/u,
  },
  openai_api_key: {
    description: "OpenAI-style API key",
    pattern: /\bsk-[A-Za-z0-9]{20,}\b/u,
  },
  pem_private_key: {
    description: "PEM private key block",
    pattern: /-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----/u,
  },
  slack_webhook: {
    description: "Slack webhook URL",
    pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+/u,
  },
};

function normalizeHostname(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/\.$/u, "");
}

function normalizeHeaderName(headerName: string): string {
  return headerName.trim().toLowerCase();
}

function makeRequestSummary(
  request: BoundaryRequest,
  hostname: string,
): RequestSummary {
  return {
    actor: request.actor,
    hostname,
    method: request.method,
    purpose: request.purpose,
    tool: request.tool,
    url: request.url,
  };
}

function makeDecision(
  decision: "allow" | "deny",
  reason: string,
  matchedRule: MatchedRule,
  requestSummary: RequestSummary,
): BoundaryDecision {
  return {
    decision,
    matchedRule,
    reason,
    requestSummary,
  };
}

function buildOutboundStringSources(request: BoundaryRequest): StringSource[] {
  const headerSources = Object.entries(request.headers)
    .sort(([leftName], [rightName]) => leftName.localeCompare(rightName))
    .map(([headerName, headerValue]) => ({
      path: `headers.${headerName}`,
      value: headerValue,
    }));

  return [
    { path: "url", value: request.url },
    ...headerSources,
    ...collectJsonStringLeaves(request.body),
  ];
}

export function evaluateRequestAgainstPolicy(
  request: BoundaryRequest,
  policy: BoundaryPolicy,
): BoundaryDecision {
  const hostname = normalizeHostname(new URL(request.url).hostname);
  const requestSummary = makeRequestSummary(request, hostname);
  const outboundSources = buildOutboundStringSources(request);
  const canonicalBody = stableStringify(request.body);

  const blockedHostname = policy.blockedHostnames.find(
    (candidateHostname) => normalizeHostname(candidateHostname) === hostname,
  );

  if (blockedHostname !== undefined) {
    return makeDecision(
      "deny",
      `Hostname "${hostname}" is blocked by policy.`,
      {
        kind: "deny",
        field: "blockedHostnames",
        value: blockedHostname,
        path: "url",
      },
      requestSummary,
    );
  }

  const blockedHeaderNames = new Map(
    policy.blockedHeaderNames.map((headerName) => [
      normalizeHeaderName(headerName),
      headerName,
    ]),
  );
  const matchedBlockedHeader = Object.keys(request.headers)
    .sort((leftName, rightName) => leftName.localeCompare(rightName))
    .find((headerName) => blockedHeaderNames.has(normalizeHeaderName(headerName)));

  if (matchedBlockedHeader !== undefined) {
    return makeDecision(
      "deny",
      `Header "${matchedBlockedHeader}" is blocked by policy.`,
      {
        kind: "deny",
        field: "blockedHeaderNames",
        value: blockedHeaderNames.get(normalizeHeaderName(matchedBlockedHeader)) ?? matchedBlockedHeader,
        path: `headers.${matchedBlockedHeader}`,
      },
      requestSummary,
    );
  }

  for (const blockedExactValue of policy.blockedExactValues) {
    const matchedSource = outboundSources.find(
      (source) => source.value === blockedExactValue,
    );

    if (matchedSource !== undefined) {
      return makeDecision(
        "deny",
        `Outbound payload contains an exact blocked value at "${matchedSource.path}".`,
        {
          kind: "deny",
          field: "blockedExactValues",
          value: blockedExactValue,
          path: matchedSource.path,
        },
        requestSummary,
      );
    }
  }

  for (const detectorName of policy.secretDetectors) {
    const detector = SECRET_DETECTORS[detectorName];

    for (const source of outboundSources) {
      if (detector.pattern.test(source.value)) {
        return makeDecision(
          "deny",
          `Secret detector "${detectorName}" matched outbound content at "${source.path}".`,
          {
            kind: "deny",
            field: "secretDetectors",
            value: detectorName,
            path: source.path,
            detail: detector.description,
          },
          requestSummary,
        );
      }
    }
  }

  for (const blockedBodyPattern of policy.blockedBodyPatterns) {
    const pattern = new RegExp(blockedBodyPattern, "u");

    if (pattern.test(canonicalBody)) {
      return makeDecision(
        "deny",
        `Body matched blocked pattern "${blockedBodyPattern}".`,
        {
          kind: "deny",
          field: "blockedBodyPatterns",
          value: blockedBodyPattern,
          path: "body",
        },
        requestSummary,
      );
    }
  }

  if (!policy.allowedTools.includes(request.tool)) {
    return makeDecision(
      "deny",
      `No allow rule matched tool "${request.tool}".`,
      {
        kind: "default_deny",
        field: "defaultDecision",
        value: policy.defaultDecision,
        detail: `allowedTools does not contain "${request.tool}"`,
      },
      requestSummary,
    );
  }

  if (!policy.allowedPurposes.includes(request.purpose)) {
    return makeDecision(
      "deny",
      `No allow rule matched purpose "${request.purpose}".`,
      {
        kind: "default_deny",
        field: "defaultDecision",
        value: policy.defaultDecision,
        detail: `allowedPurposes does not contain "${request.purpose}"`,
      },
      requestSummary,
    );
  }

  const allowedHostname = policy.allowedHostnames.find(
    (candidateHostname) => normalizeHostname(candidateHostname) === hostname,
  );

  if (allowedHostname === undefined) {
    return makeDecision(
      "deny",
      `No allow rule matched hostname "${hostname}".`,
      {
        kind: "default_deny",
        field: "defaultDecision",
        value: policy.defaultDecision,
        detail: `allowedHostnames does not contain "${hostname}"`,
      },
      requestSummary,
    );
  }

  return makeDecision(
    "allow",
    `Request matches allowed tool, purpose, and hostname coverage.`,
    {
      kind: "allow",
      field: "allowedHostnames",
      value: allowedHostname,
      path: "url",
      detail: `tool "${request.tool}" and purpose "${request.purpose}" are allowed`,
    },
    requestSummary,
  );
}
