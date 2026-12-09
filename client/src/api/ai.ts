import { api } from './client';

export function estimateCalories(data: { image: string; context?: string }) {
  return api<{
    ok: boolean;
    calories?: number;
    food?: string;
    confidence?: string;
    macros?: Record<string, number>;
    error?: string;
  }>('/api/ai/estimate', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

/** Records (or withdraws) consent to send food photos to the configured AI provider. */
export function setAIPhotoConsent(consent: boolean) {
  return api<{ ok: boolean }>('/api/ai/consent', {
    method: 'POST',
    body: JSON.stringify({ consent }),
  });
}
