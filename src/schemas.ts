import { z } from "zod";

export type JsonPrimitive = boolean | null | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

const JsonPrimitiveSchema = z.union([
  z.string(),
  z.number().finite(),
  z.boolean(),
  z.null(),
]);

export const JsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    JsonPrimitiveSchema,
    z.array(JsonValueSchema),
    z.record(z.string(), JsonValueSchema),
  ]),
);

export const ToolSchema = z.literal("send_webhook");

export const HttpMethodSchema = z.enum(["PATCH", "POST", "PUT"]);

export const SecretDetectorSchema = z.enum([
  "aws_access_key_id",
  "github_pat",
  "openai_api_key",
  "pem_private_key",
  "slack_webhook",
]);

export const RequestSchema = z.object({
  actor: z.string().min(1),
  tool: ToolSchema,
  method: HttpMethodSchema,
  url: z
    .string()
    .url()
    .refine((value) => {
      const protocol = new URL(value).protocol;
      return protocol === "http:" || protocol === "https:";
    }, "url must use http or https"),
  headers: z.record(z.string(), z.string()),
  body: JsonValueSchema,
  purpose: z.string().min(1),
});

export const PolicySchema = z
  .object({
    allowedTools: z.array(ToolSchema).min(1),
    allowedHostnames: z.array(z.string().min(1)).min(1),
    blockedHostnames: z.array(z.string().min(1)).default([]),
    blockedHeaderNames: z.array(z.string().min(1)).default([]),
    blockedBodyPatterns: z.array(z.string().min(1)).default([]),
    blockedExactValues: z.array(z.string().min(1)).default([]),
    secretDetectors: z.array(SecretDetectorSchema).default([]),
    allowedPurposes: z.array(z.string().min(1)).min(1),
    defaultDecision: z.literal("deny"),
  })
  .superRefine((policy, ctx) => {
    policy.blockedBodyPatterns.forEach((pattern, index) => {
      try {
        new RegExp(pattern, "u");
      } catch {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `blockedBodyPatterns[${index}] is not a valid JavaScript regular expression source`,
          path: ["blockedBodyPatterns", index],
        });
      }
    });
  });

export type BoundaryRequest = z.infer<typeof RequestSchema>;
export type BoundaryPolicy = z.infer<typeof PolicySchema>;
export type SecretDetectorName = z.infer<typeof SecretDetectorSchema>;
