import { request } from "../http-client";

export interface SecretMetadata {
  id: string;
  name: string;
  kind: string;
  description: string;
  system_owner?: string;
  key_version: number;
  created: string;
  updated: string;
}

export const secretsApi = {
  listSecrets(): Promise<{ items: SecretMetadata[] }> {
    return request<{ items: SecretMetadata[] }>("/api/secrets");
  },

  createSecret(body: {
    name: string;
    kind: string;
    description: string;
    value: string;
  }): Promise<SecretMetadata> {
    return request<SecretMetadata>("/api/secrets", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  updateSecret(
    id: string,
    body: {
      name?: string;
      kind?: string;
      description?: string;
      value?: string;
    },
  ): Promise<SecretMetadata> {
    return request<SecretMetadata>(`/api/secrets/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  },

  deleteSecret(id: string): Promise<void> {
    return request<void>(`/api/secrets/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },
};
