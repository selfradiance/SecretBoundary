import type { JsonValue } from "./schemas.js";

export interface StringLeaf {
  path: string;
  value: string;
}

export function stableStringify(value: JsonValue): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }

  const entries = Object.entries(value).sort(([leftKey], [rightKey]) =>
    leftKey.localeCompare(rightKey),
  );

  return `{${entries
    .map(([key, itemValue]) => `${JSON.stringify(key)}:${stableStringify(itemValue)}`)
    .join(",")}}`;
}

export function collectJsonStringLeaves(
  value: JsonValue,
  path = "body",
): StringLeaf[] {
  if (typeof value === "string") {
    return [{ path, value }];
  }

  if (value === null || typeof value !== "object") {
    return [];
  }

  if (Array.isArray(value)) {
    return value.flatMap((item, index) =>
      collectJsonStringLeaves(item, `${path}[${index}]`),
    );
  }

  return Object.entries(value)
    .sort(([leftKey], [rightKey]) => leftKey.localeCompare(rightKey))
    .flatMap(([key, itemValue]) =>
      collectJsonStringLeaves(itemValue, `${path}.${key}`),
    );
}
