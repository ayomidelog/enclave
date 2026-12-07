import { newIdempotencyKey, query, segment, Transport } from "../transport.js";
import type {
  Template,
  TemplateBuildSpec,
  TemplateBuildFileSpec,
  TemplateExportSpec,
  TemplateFetchSpec,
  TemplateImportSpec,
  TemplateInstantiateSpec,
} from "../types.js";

export class TemplatesResource {
  constructor(private readonly transport: Transport) {}

  async list(scope?: string): Promise<Template[]> {
    return this.transport.request<Template[]>(
      "GET",
      `/v1/templates${query({ scope })}`,
    );
  }

  async get(name: string, version: string, scope?: string): Promise<Template> {
    return this.transport.request<Template>(
      "GET",
      `/v1/templates/${segment(name)}/${segment(version)}${query({ scope })}`,
    );
  }

  async build(spec: TemplateBuildSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates",
      {
        sandbox: spec.sandbox,
        workspace: spec.workspace,
        name: spec.name,
        version: spec.version ?? "1",
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async buildFile(spec: TemplateBuildFileSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/build",
      {
        sandbox: spec.sandbox,
        template: spec.template,
        ...(spec.params === undefined ? {} : { params: spec.params }),
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async instantiate(
    name: string,
    version: string,
    spec: TemplateInstantiateSpec,
  ): Promise<Record<string, unknown>> {
    return this.transport.request(
      "POST",
      `/v1/templates/${segment(name)}/${segment(version)}/instantiate`,
      {
        sandbox: spec.sandbox,
        workspace: spec.workspace,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async remove(name: string, version: string, scope?: string): Promise<unknown> {
    return this.transport.request(
      "DELETE",
      `/v1/templates/${segment(name)}/${segment(version)}${query({ scope })}`,
      undefined,
      newIdempotencyKey(),
    );
  }

  async exportTemplate(
    name: string,
    version: string,
    spec: TemplateExportSpec,
  ): Promise<Record<string, unknown>> {
    return this.transport.request(
      "POST",
      `/v1/templates/${segment(name)}/${segment(version)}/export`,
      {
        output: spec.output,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async importTemplate(spec: TemplateImportSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/import",
      {
        archive: spec.archive,
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }

  async fetch(spec: TemplateFetchSpec): Promise<Template> {
    return this.transport.request<Template>(
      "POST",
      "/v1/templates/fetch",
      {
        ...(spec.url === undefined ? {} : { url: spec.url }),
        ...(spec.git === undefined ? {} : { git: spec.git }),
        ...(spec.rev === undefined ? {} : { rev: spec.rev }),
        ...(spec.path === undefined ? {} : { path: spec.path }),
        ...(spec.digest === undefined ? {} : { digest: spec.digest }),
        ...(spec.scope === undefined ? {} : { scope: spec.scope }),
      },
      spec.idempotencyKey ?? newIdempotencyKey(),
    );
  }
}
