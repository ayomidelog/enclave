// New-model network policy document types (§8 wire shape) and small
// builders. The daemon validates everything; these only shape
// well-formed requests.

export type NetAction = "allow" | "deny";
export type NetMode = "enforce" | "monitor" | "learn";
export type NetEnforcement = "ip" | "sni" | "url";
export type NetProtocol = "tcp" | "udp" | "icmp" | "any";
export type NetDefault = "allow" | "deny";
export type GenerateVerdict = "any" | "allow" | "deny" | "would_deny";
export type LearnGranularity = "host" | "registrable-domain" | "url-prefix";

export interface NetRule {
  id?: string;
  action: NetAction;
  domains?: string[];
  urls?: string[];
  cidrs?: string[];
  ports?: Array<number | string>;
  protocol?: NetProtocol;
  methods?: string[];
  enforcement?: NetEnforcement;
  comment?: string;
  expires_at?: string;
  labels?: Record<string, string>;
}

export interface NetListRef {
  reference: string;
  action: NetAction;
  exceptions?: string[];
  categories?: string[];
}

export interface NetCeiling {
  domains?: string[];
  cidrs?: string[];
}

export interface NetLayer {
  default?: NetDefault;
  rules?: NetRule[];
  lists?: NetListRef[];
  profiles?: string[];
  ceiling?: NetCeiling;
}

export interface NetPolicyBundle {
  layers: Record<string, NetLayer>;
  mode: NetMode;
  enforcement: NetEnforcement;
  dns?: Record<string, unknown>;
  response?: Record<string, unknown>;
}

export interface ExplainRequest {
  target: string;
  method?: string;
  port?: number;
  ip?: string;
  tier?: "t1" | "t2" | "t3" | "t4";
}

export function allowRule(
  domains: string[],
  options: Omit<NetRule, "action" | "domains"> = {},
): NetRule {
  return { action: "allow", domains, ...options };
}

export function denyRule(
  domains: string[],
  options: Omit<NetRule, "action" | "domains"> = {},
): NetRule {
  return { action: "deny", domains, ...options };
}

export function workspaceBundle(
  rules: NetRule[],
  options: { mode?: NetMode; enforcement?: NetEnforcement; default?: NetDefault } = {},
): NetPolicyBundle {
  return {
    layers: {
      workspace: {
        default: options.default ?? "deny",
        rules,
      },
    },
    mode: options.mode ?? "enforce",
    enforcement: options.enforcement ?? "sni",
  };
}

/// A minimal policy document fixture for tests and examples: deny by
/// default with npm registry access.
export function exampleBundle(): NetPolicyBundle {
  return workspaceBundle(
    [allowRule(["registry.npmjs.org"], { id: "npm", ports: [443], comment: "packages" })],
    { mode: "enforce", enforcement: "sni" },
  );
}
