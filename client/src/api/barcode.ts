import { api } from './client';

export interface BarcodeResult {
  ok: boolean;
  name?: string;
  caloriesPer100g?: number | null;
  macrosPer100g?: Record<string, number>;
  servingSize?: string | null;
  servingQuantity?: number | null;
  note?: string;
  /** Where the data comes from (`openfoodfacts`), and the product's page there. */
  source?: string;
  sourceUrl?: string;
  error?: string;
  /** `NOT_FOUND` when the food database does not know the product. */
  code?: string;
}

export function lookupBarcode(code: string) {
  return api<BarcodeResult>(`/api/barcode/${code}`);
}
