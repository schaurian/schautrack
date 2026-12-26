import { api } from './client';

/** One food the AI found in a photo or a description, with its own share of the totals. */
export interface AIEstimateItem {
  name: string;
  grams: number;
  calories: number;
  /** Grams of each macro the user tracks, for this item's `grams`. */
  macros?: Record<string, number>;
}

export interface AIEstimateResponse {
  ok: boolean;
  calories?: number;
  food?: string;
  confidence?: string;
  macros?: Record<string, number>;
  /** The breakdown the totals come from; empty when the model gave none. */
  items?: AIEstimateItem[];
  error?: string;
}

/**
 * Asks the AI for an estimate. Send a photo (`image`, with `context` as an
 * optional hint of up to 200 characters), or a description of the meal alone
 * (`context`, up to 1000 characters, no `image`).
 */
export function estimateCalories(data: { image?: string; context?: string }) {
  return api<AIEstimateResponse>('/api/ai/estimate', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

/** Records (or withdraws) consent to send food photos and descriptions to the configured AI provider. */
export function setAIPhotoConsent(consent: boolean) {
  return api<{ ok: boolean }>('/api/ai/consent', {
    method: 'POST',
    body: JSON.stringify({ consent }),
  });
}
